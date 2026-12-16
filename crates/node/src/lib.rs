use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};

use http::Method;
use indexmap::IndexMap;
use koon_core::binding::{self, Parked, StreamState};
use koon_core::header_value;
use koon_core::multipart::Multipart;
use koon_core::options::{Hook, Kind, OptionError, Options, Scope, Target, Value};
use koon_core::profile::BrowserProfile;
use koon_core::{Body, Client, CookieParams, Error as KoonError, SkippedCookie, WsMessage};
use napi::bindgen_prelude::*;
use napi::threadsafe_function::{ErrorStrategy, ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi::{JsFunction, JsObject, JsString, JsUnknown, NapiRaw, NapiValue, Ref, Status, ValueType};
use napi_derive::napi;

/// Install a panic hook that logs to stderr before aborting.
/// This captures Rust panics that would otherwise silently crash the Node.js process.
static RUNTIME: OnceLock<tokio::runtime::Handle> = OnceLock::new();

fn runtime() -> &'static tokio::runtime::Handle {
    RUNTIME.get().expect("the module is initialised")
}

#[napi::module_init]
fn init_module() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("failed to start the tokio runtime");
    let _ = RUNTIME.set(runtime.handle().clone());
    create_custom_tokio_runtime(runtime);
    std::panic::set_hook(Box::new(|info| {
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("<unnamed>");
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "Box<dyn Any>".to_string()
        };
        let location = info.location().map_or_else(
            || "<unknown>".to_string(),
            |l| format!("{}:{}:{}", l.file(), l.line(), l.column()),
        );

        eprintln!("\n[koon] PANIC in thread '{thread_name}' at {location}:");
        eprintln!("[koon]   {payload}");
        eprintln!(
            "[koon] backtrace:\n{}",
            std::backtrace::Backtrace::force_capture()
        );
    }));
}

/// A core error as a JS error. The code goes into the message as a `[CODE]`
/// prefix, `[CODE:phase]` for a request's transport failure, which index.js
/// moves into `err.code` and `err.phase`: napi-rs sets `code` to its own
/// status name, and an async function can only reject with that. A hook's
/// error becomes `[HOOK_ERROR] #id`, for which index.js rejects with the
/// value the hook threw (see [`hook_outcome`]).
fn koon_napi_error(error: KoonError) -> napi::Error {
    let phase = error.phase();
    napi::Error::from_reason(match error.into_kind() {
        KoonError::Hook(inner) => match inner.downcast::<ThrownByHook>() {
            Ok(thrown) => format!("[HOOK_ERROR] #{}", thrown.0),
            Err(other) => format!("[HOOK_ERROR] {other}"),
        },
        error => match phase {
            Some(phase) => format!("[{}:{}] {error}", error.code(), phase.as_str()),
            None => format!("[{}] {error}", error.code()),
        },
    })
}

/// A hook threw: index.js keeps the thrown value under this id until the
/// request it failed rejects with it.
#[derive(Debug)]
struct ThrownByHook(u64);

impl std::fmt::Display for ThrownByHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "hook error #{}", self.0)
    }
}

impl std::error::Error for ThrownByHook {}

/// An argument the binding rejects itself, with the core's `INVALID_ARGUMENT` code.
fn invalid_argument(message: impl std::fmt::Display) -> napi::Error {
    koon_napi_error(KoonError::InvalidArgument(message.to_string(), None))
}

/// A whole number >= 0 from JS, taken as a number rather than napi's `u32`,
/// whose `ToUint32` conversion wraps -1 to 4294967295 and truncates 1.5 to 1.
fn whole_number<T: TryFrom<u64>>(name: &str, value: f64) -> Result<T> {
    if !(value >= 0.0 && value.fract() == 0.0) {
        return Err(invalid_argument(format!(
            "{name} must be a whole number >= 0, got {value}"
        )));
    }
    let whole = value as u64;
    match T::try_from(whole) {
        Ok(number) if whole as f64 == value => Ok(number),
        _ => Err(invalid_argument(format!("{name} is too large: {value}"))),
    }
}

/// The method and body of a request, as the core takes them.
fn method_and_body(method: &str, body: Option<Either<String, Buffer>>) -> Result<(Method, Body)> {
    let method = koon_core::parse_method(method).map_err(koon_napi_error)?;
    let body = match body {
        None => Body::empty(),
        Some(Either::A(text)) => text.into(),
        Some(Either::B(buffer)) => Vec::from(buffer).into(),
    };
    Ok((method, body))
}

/// Headers from JS, in order: an object (insertion order) or an array of
/// `[name, value]` pairs, which may repeat a name. index.js turns other
/// iterables of pairs (a `Map`, a fetch `Headers`) into an array.
#[derive(Default)]
pub struct Headers(Vec<(String, String)>);

impl TypeName for Headers {
    fn type_name() -> &'static str {
        "Headers"
    }

    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl ValidateNapiValue for Headers {}

impl FromNapiValue for Headers {
    unsafe fn from_napi_value(
        env: napi::sys::napi_env,
        value: napi::sys::napi_value,
    ) -> Result<Self> {
        let mut is_array = false;
        unsafe {
            napi::check_status!(napi::sys::napi_is_array(env, value, &mut is_array))?;
            if !is_array {
                let map = IndexMap::<String, String>::from_napi_value(env, value)?;
                return Ok(Self(map.into_iter().collect()));
            }
            let pairs = Vec::<Vec<String>>::from_napi_value(env, value).map_err(|_| {
                invalid_argument("headers must be an object or an array of [name, value] pairs")
            })?;
            pairs
                .into_iter()
                .enumerate()
                .map(|(index, pair)| match <[String; 2]>::try_from(pair) {
                    Ok([name, value]) => Ok((name, value)),
                    Err(_) => Err(invalid_argument(format!(
                        "headers[{index}] must be a [name, value] pair of strings"
                    ))),
                })
                .collect::<Result<_>>()
                .map(Headers)
        }
    }
}

fn headers(headers: Option<Headers>) -> Vec<(String, String)> {
    headers.unwrap_or_default().0
}

/// Headers as an array of `{ name, value }` objects, built from the pairs where they are, with
/// the two key strings made once for the whole array.
struct HeaderArray<T>(T);

impl<T: AsRef<[(String, String)]>> ToNapiValue for HeaderArray<T> {
    unsafe fn to_napi_value(
        env: napi::sys::napi_env,
        array: Self,
    ) -> Result<napi::sys::napi_value> {
        let env = unsafe { Env::from_raw(env) };
        let pairs = array.0.as_ref();
        let (name_key, value_key) = (env.create_string("name")?, env.create_string("value")?);
        let mut list = env.create_array_with_length(pairs.len())?;
        for (index, (name, value)) in pairs.iter().enumerate() {
            let mut header = env.create_object()?;
            header.set_property(name_key, env.create_string(name)?)?;
            header.set_property(value_key, env.create_string(value)?)?;
            list.set_element(index as u32, header)?;
        }
        Ok(unsafe { list.raw() })
    }
}

fn to_js<T: ToNapiValue>(env: Env, value: T) -> Result<JsUnknown> {
    unsafe {
        let raw = T::to_napi_value(env.raw(), value)?;
        Ok(JsUnknown::from_raw_unchecked(env.raw(), raw))
    }
}

/// A JS value converted from Rust data on first access and then kept for the
/// lifetime of its owner, so a getter returns the same object every time:
/// `resp.headers[i]` in a loop does not rebuild the array on each access,
/// and a body's memory is handed to a single Buffer (V8 refuses a second
/// external buffer over the same memory).
#[derive(Default)]
struct JsCache(OnceLock<Ref<()>>);

impl JsCache {
    fn get_or_init<T: ToNapiValue>(&self, env: Env, init: impl FnOnce() -> T) -> Result<JsUnknown> {
        if let Some(reference) = self.0.get() {
            return env.get_reference_value(reference);
        }
        let reference = env.create_reference(to_js(env, init())?)?;
        env.get_reference_value(self.0.get_or_init(|| reference))
    }

    /// Release the value, so it is garbage-collected along with its owner.
    fn release(self, env: Env) -> Result<()> {
        match self.0.into_inner() {
            Some(mut reference) => reference.unref(env).map(drop),
            None => Ok(()),
        }
    }
}

type RequestHookFn = ThreadsafeFunction<(String, String), ErrorStrategy::Fatal>;
type ResponseHookFn =
    ThreadsafeFunction<(u16, String, HeaderArray<Vec<(String, String)>>), ErrorStrategy::Fatal>;

/// What a hook's wrapper (`safeHook` in index.js) returned: `true` to go
/// on, `false` to stop a redirect, or the id under which it keeps the value
/// the hook threw. That fails the request with [`KoonError::Hook`], and its
/// promise rejects with the thrown value (see [`koon_napi_error`]).
fn hook_outcome(value: JsUnknown) -> std::result::Result<bool, KoonError> {
    match value.get_type() {
        Ok(ValueType::Boolean) => Ok(value
            .coerce_to_bool()
            .and_then(|b| b.get_value())
            .unwrap_or(true)),
        Ok(ValueType::Number) => {
            let id = value.coerce_to_number().and_then(|n| n.get_double());
            Err(KoonError::Hook(Box::new(ThrownByHook(
                id.unwrap_or_default() as u64,
            ))))
        }
        _ => Ok(true),
    }
}

/// Call a hook on the JS thread and wait for its outcome. The core calls
/// hooks synchronously from inside an async task, so the JS call is waited
/// on with a blocking channel receive; `block_in_place` moves the worker's
/// other tasks elsewhere meanwhile. A call that cannot be made (the
/// environment is shutting down) goes on as without a hook.
fn call_hook<T: 'static>(
    tsfn: &ThreadsafeFunction<T, ErrorStrategy::Fatal>,
    args: T,
) -> std::result::Result<bool, KoonError> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let queued = tsfn.call_with_return_value(
        args,
        ThreadsafeFunctionCallMode::Blocking,
        move |returned: JsUnknown| {
            let _ = tx.send(hook_outcome(returned));
            Ok(())
        },
    );
    if queued != Status::Ok {
        return Ok(true);
    }
    tokio::task::block_in_place(|| rx.recv().unwrap_or(Ok(true)))
}

fn on_request_hook(
    tsfn: RequestHookFn,
) -> impl Fn(&str, &str) -> std::result::Result<(), KoonError> + Send + Sync + 'static {
    move |method: &str, url: &str| call_hook(&tsfn, (method.to_string(), url.to_string())).map(drop)
}

fn on_response_hook(
    tsfn: ResponseHookFn,
) -> impl Fn(u16, &str, &[(String, String)]) -> std::result::Result<(), KoonError> + Send + Sync + 'static
{
    move |status: u16, url: &str, headers: &[(String, String)]| {
        call_hook(
            &tsfn,
            (status, url.to_string(), HeaderArray(headers.to_vec())),
        )
        .map(drop)
    }
}

/// Follows the redirect unless the hook returned exactly `false`.
fn on_redirect_hook(
    tsfn: ResponseHookFn,
) -> impl Fn(u16, &str, &[(String, String)]) -> std::result::Result<bool, KoonError>
+ Send
+ Sync
+ 'static {
    move |status: u16, url: &str, headers: &[(String, String)]| {
        call_hook(
            &tsfn,
            (status, url.to_string(), HeaderArray(headers.to_vec())),
        )
    }
}

/// A hook kept by a client for its whole lifetime must not keep the Node.js
/// event loop (and so the process) alive after the client is gone.
fn unref<T: 'static>(
    env: Env,
    mut tsfn: ThreadsafeFunction<T, ErrorStrategy::Fatal>,
) -> Result<ThreadsafeFunction<T, ErrorStrategy::Fatal>> {
    tsfn.unref(&env)?;
    Ok(tsfn)
}

/// The scope an options argument is read for, and whether its hooks are
/// unref'd: a client keeps them for its whole lifetime, which must not keep
/// the Node.js event loop (and so the process) alive after the client is
/// gone; a request's live only as long as the call.
pub trait OptionScope {
    const SCOPE: Scope;
    const UNREF_HOOKS: bool;
}

pub struct ClientScope;
pub struct RequestScope;
pub struct StreamScope;
pub struct ProxyScope;
pub struct VerifyScope;

impl OptionScope for ClientScope {
    const SCOPE: Scope = Scope::Client;
    const UNREF_HOOKS: bool = true;
}

impl OptionScope for RequestScope {
    const SCOPE: Scope = Scope::Request;
    const UNREF_HOOKS: bool = false;
}

impl OptionScope for StreamScope {
    const SCOPE: Scope = Scope::Stream;
    const UNREF_HOOKS: bool = false;
}

impl OptionScope for ProxyScope {
    const SCOPE: Scope = Scope::Proxy;
    const UNREF_HOOKS: bool = false;
}

impl OptionScope for VerifyScope {
    const SCOPE: Scope = Scope::Verify;
    const UNREF_HOOKS: bool = false;
}

/// An options object (documented in index.d.ts), read into the core's
/// [`Options`] on the JS thread: every key is checked against the option
/// table, so a misspelled one throws `INVALID_ARGUMENT` instead of being
/// dropped. `undefined` and `null` are no options.
pub struct Opts<S>(Options, PhantomData<S>);

impl<S> Opts<S> {
    fn into_inner(self) -> Options {
        self.0
    }
}

impl<S> TypeName for Opts<S> {
    fn type_name() -> &'static str {
        "Options"
    }

    fn value_type() -> ValueType {
        ValueType::Object
    }
}

impl<S> ValidateNapiValue for Opts<S> {}

impl<S: OptionScope> FromNapiValue for Opts<S> {
    unsafe fn from_napi_value(
        env: napi::sys::napi_env,
        value: napi::sys::napi_value,
    ) -> Result<Self> {
        let (env, value) = unsafe {
            (
                Env::from_raw(env),
                JsUnknown::from_raw_unchecked(env, value),
            )
        };
        read_options(env, value, S::SCOPE, S::UNREF_HOOKS).map(|options| Self(options, PhantomData))
    }
}

fn option_error(error: OptionError) -> napi::Error {
    koon_napi_error(error.into())
}

fn read_options(env: Env, value: JsUnknown, scope: Scope, unref_hooks: bool) -> Result<Options> {
    let mut options = Options::new(scope, Target::Node);
    match value.get_type()? {
        ValueType::Undefined | ValueType::Null => return Ok(options),
        ValueType::Object if !value.is_array()? && !value.is_buffer()? => {}
        _ => return Err(invalid_argument("options must be an object")),
    }
    let object = unsafe { JsObject::from_raw_unchecked(env.raw(), value.raw()) };
    for key in own_keys(env, &object)? {
        let spec = options.spec(&key).map_err(option_error)?;
        let value: JsUnknown = object.get_named_property(&key)?;
        let value = match spec.kind {
            Kind::Hook(hook) if value.get_type()? == ValueType::Function => {
                hook_value(env, &value, hook, unref_hooks)?
            }
            Kind::Headers if value.get_type()? == ValueType::Object && !value.is_buffer()? => {
                let headers = unsafe { Headers::from_napi_value(env.raw(), value.raw())? };
                Value::Pairs(headers.0)
            }
            _ => js_value(env, value)?,
        };
        options.set_option(spec, value).map_err(option_error)?;
    }
    Ok(options)
}

/// The enumerable string keys of `object`, inherited ones included, as
/// `for...in` lists them.
fn own_keys(env: Env, object: &JsObject) -> Result<Vec<String>> {
    let mut names = std::ptr::null_mut();
    let names = unsafe {
        napi::check_status!(napi::sys::napi_get_all_property_names(
            env.raw(),
            object.raw(),
            napi::sys::KeyCollectionMode::include_prototypes,
            napi::sys::KeyFilter::enumerable | napi::sys::KeyFilter::skip_symbols,
            napi::sys::KeyConversion::numbers_to_strings,
            &mut names,
        ))?;
        JsObject::from_raw_unchecked(env.raw(), names)
    };
    (0..names.get_array_length()?)
        .map(|index| {
            names
                .get_element::<JsString>(index)?
                .into_utf8()?
                .into_owned()
        })
        .collect()
}

/// A JS value as the core's option [`Value`]; a shape no option takes is
/// [`Value::Other`], which the core reports with the type it expected.
fn js_value(env: Env, value: JsUnknown) -> Result<Value> {
    Ok(match value.get_type()? {
        ValueType::Undefined | ValueType::Null => Value::Null,
        ValueType::Boolean => Value::Bool(value.coerce_to_bool()?.get_value()?),
        ValueType::Number => Value::Float(value.coerce_to_number()?.get_double()?),
        ValueType::String => Value::Text(value.coerce_to_string()?.into_utf8()?.into_owned()?),
        ValueType::Object if value.is_buffer()? => {
            let buffer = unsafe { Buffer::from_napi_value(env.raw(), value.raw())? };
            Value::Bytes(buffer.to_vec())
        }
        ValueType::Object if value.is_array()? => {
            match unsafe { Vec::<String>::from_napi_value(env.raw(), value.raw()) } {
                Ok(texts) => Value::Texts(texts),
                Err(_) => Value::Other,
            }
        }
        ValueType::Object => {
            match unsafe { IndexMap::<String, String>::from_napi_value(env.raw(), value.raw()) } {
                Ok(map) => Value::Pairs(map.into_iter().collect()),
                Err(_) => Value::Other,
            }
        }
        _ => Value::Other,
    })
}

/// A hook function as the core's hook value, called on the JS thread.
fn hook_value(env: Env, value: &JsUnknown, hook: Hook, unref_hooks: bool) -> Result<Value> {
    let (env_raw, raw) = unsafe { (env.raw(), value.raw()) };
    Ok(match hook {
        Hook::Request => {
            let tsfn = unsafe { RequestHookFn::from_napi_value(env_raw, raw)? };
            let tsfn = if unref_hooks { unref(env, tsfn)? } else { tsfn };
            Value::RequestHook(Arc::new(on_request_hook(tsfn)))
        }
        Hook::Response => {
            let tsfn = unsafe { ResponseHookFn::from_napi_value(env_raw, raw)? };
            let tsfn = if unref_hooks { unref(env, tsfn)? } else { tsfn };
            Value::ResponseHook(Arc::new(on_response_hook(tsfn)))
        }
        Hook::Redirect => {
            let tsfn = unsafe { ResponseHookFn::from_napi_value(env_raw, raw)? };
            let tsfn = if unref_hooks { unref(env, tsfn)? } else { tsfn };
            Value::RedirectHook(Arc::new(on_redirect_hook(tsfn)))
        }
    })
}

/// A cookie in the Playwright/CDP shape; converted by the core's
/// [`CookieParams`].
#[napi(object)]
pub struct KoonCookie {
    pub name: String,
    pub value: String,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub url: Option<String>,
    pub expires: Option<f64>,
    pub secure: Option<bool>,
    pub http_only: Option<bool>,
    pub same_site: Option<String>,
    pub host_only: Option<bool>,
    /// CDP's `{ topLevelSite, hasCrossSiteAncestor }` or Playwright's
    /// top-level site string; `null` for none.
    pub partition_key: Option<JsUnknown>,
    /// Playwright's `hasCrossSiteAncestor` for a string `partitionKey`.
    #[napi(js_name = "_crHasCrossSiteAncestor")]
    pub cr_has_cross_site_ancestor: Option<bool>,
    pub partition_key_opaque: Option<bool>,
}

impl TryFrom<KoonCookie> for CookieParams {
    type Error = napi::Error;

    fn try_from(cookie: KoonCookie) -> Result<Self> {
        let (top_level_site, cross_site_ancestor) =
            partition_key(cookie.partition_key, cookie.cr_has_cross_site_ancestor)?;
        Ok(binding::CookieFields {
            name: cookie.name,
            value: cookie.value,
            domain: cookie.domain,
            path: cookie.path,
            url: cookie.url,
            expires: cookie.expires,
            http_only: cookie.http_only,
            secure: cookie.secure,
            same_site: cookie.same_site,
            host_only: cookie.host_only,
            top_level_site,
            cross_site_ancestor,
            partition_key_opaque: cookie.partition_key_opaque,
        }
        .into())
    }
}

/// A cookie's partition key from CDP's or Playwright's fields: the top-level site and whether
/// a cross-site ancestor is involved.
fn partition_key(
    key: Option<JsUnknown>,
    cross_site_ancestor: Option<bool>,
) -> Result<(Option<String>, Option<bool>)> {
    Ok(match key {
        None => (None, cross_site_ancestor),
        Some(key) => match key.get_type()? {
            ValueType::Null => (None, cross_site_ancestor),
            ValueType::String => (
                Some(key.coerce_to_string()?.into_utf8()?.into_owned()?),
                cross_site_ancestor,
            ),
            ValueType::Object => {
                let key = key.coerce_to_object()?;
                let site = key
                    .get::<_, String>("topLevelSite")?
                    .ok_or_else(|| invalid_argument("partitionKey has no topLevelSite"))?;
                (Some(site), key.get::<_, bool>("hasCrossSiteAncestor")?)
            }
            _ => {
                return Err(invalid_argument(
                    "partitionKey must be a string, an object or null",
                ));
            }
        },
    })
}

/// A cookie as `cookies()` returns it, in the shape `setCookies()` takes.
#[napi(object, object_from_js = false)]
pub struct KoonExportedCookie {
    pub name: String,
    pub value: String,
    pub domain: Option<String>,
    pub path: Option<String>,
    pub expires: Option<f64>,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
    pub host_only: Option<bool>,
    /// The top-level site of a partitioned cookie.
    pub partition_key: Option<String>,
}

impl From<binding::ExportedCookie> for KoonExportedCookie {
    fn from(cookie: binding::ExportedCookie) -> Self {
        Self {
            name: cookie.name,
            value: cookie.value,
            domain: cookie.domain,
            path: cookie.path,
            expires: cookie.expires,
            secure: cookie.secure,
            http_only: cookie.http_only,
            same_site: cookie.same_site,
            host_only: cookie.host_only,
            partition_key: cookie.partition_key,
        }
    }
}

/// A cookie `setCookies()` did not import: its position in the array given
/// (0-based), its name and why.
#[napi(object, object_from_js = false)]
pub struct KoonSkippedCookie {
    pub index: u32,
    pub name: String,
    pub reason: String,
}

impl From<SkippedCookie> for KoonSkippedCookie {
    fn from(skipped: SkippedCookie) -> Self {
        Self {
            index: skipped.index as u32,
            name: skipped.name,
            reason: skipped.reason,
        }
    }
}

/// A field of a multipart/form-data request: `value` or `fileData`.
#[napi(object)]
pub struct KoonMultipartField {
    pub name: String,
    pub value: Option<String>,
    pub file_data: Option<Buffer>,
    pub filename: Option<String>,
    pub content_type: Option<String>,
}

fn build_multipart(fields: Vec<KoonMultipartField>) -> Result<Multipart> {
    const ERRORS: binding::FieldErrors = binding::FieldErrors {
        both: |name| format!("multipart field '{name}' has both value and fileData"),
        neither: |name| format!("multipart field '{name}' has neither value nor fileData"),
    };
    binding::build_multipart(
        fields.into_iter().map(|field| binding::FormField {
            name: field.name,
            value: field.value,
            file_data: field.file_data.map(Into::into),
            filename: field.filename,
            content_type: field.content_type,
        }),
        &ERRORS,
    )
    .map_err(invalid_argument)
}

/// A multipart/form-data body with its Content-Type (`koonFetch` sends a
/// `FormData` this way).
#[napi(object, object_from_js = false)]
pub struct KoonEncodedBody {
    pub body: Buffer,
    pub content_type: String,
}

/// A WebSocket message.
#[napi(object)]
pub struct KoonWsMessage {
    pub is_text: bool,
    pub data: Buffer,
}

/// A response with its body read completely.
#[napi(custom_finalize)]
pub struct KoonResponse {
    #[napi(readonly)]
    pub status: u16,
    #[napi(readonly)]
    pub version: String,
    #[napi(readonly)]
    pub url: String,
    #[napi(readonly)]
    pub bytes_sent: f64,
    #[napi(readonly)]
    pub bytes_received: f64,
    #[napi(readonly)]
    pub tls_resumed: bool,
    #[napi(readonly)]
    pub connection_reused: bool,
    #[napi(readonly)]
    pub remote_address: Option<String>,
    /// Worked out on first access (see `blocked_by()`).
    blocked_by: std::sync::OnceLock<Option<&'static str>>,
    headers: Vec<(String, String)>,
    request_headers: Vec<(String, String)>,
    /// Shared with the `body` Buffer once that is created, without a copy.
    body: Buffer,
    headers_js: JsCache,
    request_headers_js: JsCache,
    body_js: JsCache,
}

impl From<koon_core::HttpResponse> for KoonResponse {
    fn from(response: koon_core::HttpResponse) -> Self {
        Self {
            blocked_by: std::sync::OnceLock::new(),
            status: response.status,
            version: response.version,
            url: response.url,
            bytes_sent: response.bytes_sent as f64,
            bytes_received: response.bytes_received as f64,
            tls_resumed: response.tls_resumed,
            connection_reused: response.connection_reused,
            remote_address: response.remote_address,
            headers: response.headers,
            request_headers: response.request_headers,
            body: response.body.into(),
            headers_js: JsCache::default(),
            request_headers_js: JsCache::default(),
            body_js: JsCache::default(),
        }
    }
}

impl ObjectFinalize for KoonResponse {
    fn finalize(self, env: Env) -> Result<()> {
        let headers = self.headers_js.release(env);
        let request_headers = self.request_headers_js.release(env);
        let body = self.body_js.release(env);
        headers.and(request_headers).and(body)
    }
}

#[napi]
impl KoonResponse {
    /// The bot protection that answered instead of the page, or `null`.
    #[napi(getter)]
    pub fn blocked_by(&self) -> Option<String> {
        self.blocked_by
            .get_or_init(|| {
                koon_core::blocked_by(self.status, &self.headers, &self.body, &self.url)
            })
            .map(str::to_owned)
    }

    /// Alias for `status`.
    #[napi(getter)]
    pub const fn status_code(&self) -> u16 {
        self.status
    }

    #[napi(getter)]
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    #[napi(getter)]
    pub fn headers(&self, env: Env) -> Result<JsUnknown> {
        self.headers_js
            .get_or_init(env, || HeaderArray(self.headers.as_slice()))
    }

    #[napi(getter)]
    pub fn request_headers(&self, env: Env) -> Result<JsUnknown> {
        self.request_headers_js
            .get_or_init(env, || HeaderArray(self.request_headers.as_slice()))
    }

    #[napi(getter)]
    pub fn body(&self, env: Env) -> Result<JsUnknown> {
        self.body_js.get_or_init(env, || self.body.clone())
    }

    #[napi(getter)]
    pub fn content_type(&self) -> Option<String> {
        header_value(&self.headers, "content-type").map(str::to_string)
    }

    #[napi]
    pub fn header(&self, name: String) -> Option<String> {
        header_value(&self.headers, &name).map(str::to_string)
    }

    /// The body decoded with the charset of its Content-Type, else UTF-8.
    #[napi]
    pub fn text(&self, env: Env) -> Result<JsString> {
        env.create_string(&koon_core::decode_body_text(
            &self.body,
            header_value(&self.headers, "content-type"),
        ))
    }

    /// `JSON.parse()` of `text()`.
    #[napi]
    pub fn json(&self, env: Env) -> Result<JsUnknown> {
        let text = self.text(env)?;
        let json: JsObject = env.get_global()?.get_named_property("JSON")?;
        let parse: JsFunction = json.get_named_property("parse")?;
        parse.call(None, &[text])
    }
}

/// The HTTP client with browser fingerprint impersonation.
#[napi]
pub struct Koon {
    /// Shared with the requests the `_start*` methods run as tasks of their own.
    client: Arc<Client>,
}

#[napi]
impl Koon {
    #[napi(constructor)]
    pub fn new(options: Opts<ClientScope>) -> Result<Self> {
        let client = options
            .into_inner()
            .client_builder()
            .and_then(|builder| builder.build())
            .map_err(koon_napi_error)?;
        Ok(Self {
            client: Arc::new(client),
        })
    }

    #[napi(getter)]
    pub fn user_agent(&self) -> Option<String> {
        self.client.user_agent().map(str::to_string)
    }

    #[napi]
    pub fn export_profile(&self) -> Result<String> {
        self.client
            .profile()
            .to_json_pretty()
            .map_err(|e| koon_napi_error(KoonError::Json(e)))
    }

    /// Send a request; index.js defines `request()` and the verbs (get, post, ...) on top of
    /// this and of `_start`, which index.js uses where an `AbortSignal` may cancel it.
    #[napi(js_name = "_request")]
    pub async fn request(
        &self,
        method: String,
        url: String,
        body: Option<Either<String, Buffer>>,
        options: Opts<RequestScope>,
    ) -> Result<KoonResponse> {
        let started = self.buffered(method, url, body, options)?.await;
        buffered(started)
    }

    /// Send a multipart request (`postMultipart()` in index.js).
    #[napi(js_name = "_requestMultipart")]
    pub async fn request_multipart(
        &self,
        url: String,
        fields: Vec<KoonMultipartField>,
        options: Opts<RequestScope>,
    ) -> Result<KoonResponse> {
        buffered(self.multipart(url, fields, options)?.await)
    }

    /// Send a streaming request (`requestStreaming()` in index.js, koonFetch).
    #[napi(js_name = "_requestStreaming")]
    pub async fn request_streaming(
        &self,
        method: String,
        url: String,
        body: Option<Either<String, Buffer>>,
        options: Opts<StreamScope>,
    ) -> Result<KoonStreamingResponse> {
        match self.streaming(method, url, body, options)?.await {
            Ok(Started::Streaming(response)) => Ok(response.into()),
            Ok(Started::Buffered(_)) => unreachable!("a streaming request streams"),
            Err(error) => Err(koon_napi_error(error)),
        }
    }

    /// Start a request as a task of its own, which index.js can cancel.
    #[napi(js_name = "_start")]
    pub fn start(
        &self,
        method: String,
        url: String,
        body: Option<Either<String, Buffer>>,
        options: Opts<RequestScope>,
    ) -> Result<KoonPendingResponse> {
        Ok(KoonPendingResponse::spawn(
            self.buffered(method, url, body, options)?,
        ))
    }

    /// Start a multipart request as a task of its own.
    #[napi(js_name = "_startMultipart")]
    pub fn start_multipart(
        &self,
        url: String,
        fields: Vec<KoonMultipartField>,
        options: Opts<RequestScope>,
    ) -> Result<KoonPendingResponse> {
        Ok(KoonPendingResponse::spawn(
            self.multipart(url, fields, options)?,
        ))
    }

    /// Start a streaming request as a task of its own.
    #[napi(js_name = "_startStreaming")]
    pub fn start_streaming(
        &self,
        method: String,
        url: String,
        body: Option<Either<String, Buffer>>,
        options: Opts<StreamScope>,
    ) -> Result<KoonPendingResponse> {
        Ok(KoonPendingResponse::spawn(
            self.streaming(method, url, body, options)?,
        ))
    }

    /// A multipart/form-data body with the boundary of the profile's
    /// browser, as `postMultipart()` sends it (for a `FormData` in koonFetch).
    #[napi(js_name = "_encodeMultipart")]
    pub fn encode_multipart(&self, fields: Vec<KoonMultipartField>) -> Result<KoonEncodedBody> {
        let (body, content_type) =
            build_multipart(fields)?.build_with(self.client.boundary_style());
        Ok(KoonEncodedBody {
            body: body.into(),
            content_type,
        })
    }

    #[napi]
    pub fn save_session(&self) -> Result<String> {
        self.client.save_session().map_err(koon_napi_error)
    }

    #[napi]
    pub fn load_session(&self, json: String) -> Result<()> {
        self.client.load_session(&json).map_err(koon_napi_error)
    }

    #[napi]
    pub fn save_session_to_file(&self, path: String) -> Result<()> {
        self.client
            .save_session_to_file(&path)
            .map_err(koon_napi_error)
    }

    #[napi]
    pub fn load_session_from_file(&self, path: String) -> Result<()> {
        self.client
            .load_session_from_file(&path)
            .map_err(koon_napi_error)
    }

    #[napi]
    pub fn total_bytes_sent(&self) -> f64 {
        self.client.total_bytes_sent() as f64
    }

    #[napi]
    pub fn total_bytes_received(&self) -> f64 {
        self.client.total_bytes_received() as f64
    }

    #[napi]
    pub fn reset_counters(&self) {
        self.client.reset_counters();
    }

    #[napi]
    pub fn clear_cookies(&self) {
        self.client.clear_cookies();
    }

    /// Returns the cookies that were not imported.
    #[napi]
    pub fn set_cookies(&self, cookies: Vec<KoonCookie>) -> Result<Vec<KoonSkippedCookie>> {
        let skipped = self
            .client
            .set_cookie_params(
                cookies
                    .into_iter()
                    .map(CookieParams::try_from)
                    .collect::<Result<_>>()?,
            )
            .map_err(koon_napi_error)?;
        Ok(skipped.into_iter().map(KoonSkippedCookie::from).collect())
    }

    #[napi]
    pub fn cookies(&self) -> Vec<KoonExportedCookie> {
        self.client
            .cookie_params()
            .into_iter()
            .map(|cookie| binding::ExportedCookie::from(cookie).into())
            .collect()
    }

    /// Every built-in profile name, as `BrowserProfile::names` lists them.
    #[napi]
    pub fn browsers() -> Vec<String> {
        BrowserProfile::names()
            .map(|profile| profile.name)
            .collect()
    }

    #[napi]
    pub fn close(&self) {
        self.client.close();
    }

    #[napi]
    pub async fn shutdown(&self) {
        self.client.shutdown().await;
    }

    #[napi]
    pub async fn websocket(&self, url: String, headers: Option<Headers>) -> Result<KoonWebSocket> {
        let socket = self
            .client
            .websocket_with_headers(&url, self::headers(headers))
            .await
            .map_err(koon_napi_error)?;
        Ok(KoonWebSocket {
            socket: Arc::new(socket),
            parked: Parked::default(),
        })
    }
}

impl Koon {
    /// A request, sent buffered.
    fn buffered(
        &self,
        method: String,
        url: String,
        body: Option<Either<String, Buffer>>,
        options: Opts<RequestScope>,
    ) -> Result<impl Future<Output = StartedResult> + Send + 'static> {
        let (method, body) = method_and_body(&method, body)?;
        let options = options.into_inner().request_options();
        let client = self.client.clone();
        Ok(async move {
            let response = client.send(method, &url, body, options).await?;
            Ok(Started::Buffered(response))
        })
    }

    /// A multipart POST, sent like any other request.
    fn multipart(
        &self,
        url: String,
        fields: Vec<KoonMultipartField>,
        options: Opts<RequestScope>,
    ) -> Result<impl Future<Output = StartedResult> + Send + 'static> {
        let form = build_multipart(fields)?;
        let mut options = options.into_inner().request_options();
        let body = binding::encode_multipart(&self.client, form, &mut options);
        let client = self.client.clone();
        Ok(async move {
            let response = client.send(Method::POST, &url, body, options).await?;
            Ok(Started::Buffered(response))
        })
    }

    /// A request whose body is read by the caller.
    fn streaming(
        &self,
        method: String,
        url: String,
        body: Option<Either<String, Buffer>>,
        options: Opts<StreamScope>,
    ) -> Result<impl Future<Output = StartedResult> + Send + 'static> {
        let (method, body) = method_and_body(&method, body)?;
        let options = options.into_inner();
        let decode = options.decode();
        let options = options.request_options();
        let client = self.client.clone();
        Ok(async move {
            let mut response = client.send_streaming(method, &url, body, options).await?;
            if decode {
                response.decode_content();
            }
            Ok(Started::Streaming(response))
        })
    }
}

/// The response of a request sent buffered.
fn buffered(started: StartedResult) -> Result<KoonResponse> {
    match started {
        Ok(Started::Buffered(response)) => Ok(response.into()),
        Ok(Started::Streaming(_)) => unreachable!("a buffered request is buffered"),
        Err(error) => Err(koon_napi_error(error)),
    }
}

/// Reading a streaming body after `collect()` read it or `cancel()`
/// dropped it: the core's `BODY_ERROR`, as in the Python binding.
const STREAM_CONSUMED: &str = "the response body was already read by collect() or cancelled";

/// What a started request settles with.
enum Started {
    Buffered(koon_core::HttpResponse),
    Streaming(koon_core::StreamingResponse),
}

type StartedResult = std::result::Result<Started, KoonError>;

/// A request a `Koon._start*` method started as a task of its own, so that
/// index.js can cancel it when the caller's `AbortSignal` fires.
#[napi]
pub struct KoonPendingResponse {
    receiver: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<StartedResult>>>,
    task: tokio::task::AbortHandle,
}

impl KoonPendingResponse {
    fn spawn(request: impl Future<Output = StartedResult> + Send + 'static) -> Self {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let task = spawn(async move {
            let _ = sender.send(request.await);
        });
        Self {
            receiver: std::sync::Mutex::new(Some(receiver)),
            task: task.abort_handle(),
        }
    }
}

#[napi]
impl KoonPendingResponse {
    /// The response once it is complete, or for a streaming request once its
    /// head has arrived. Rejects with `BODY_ERROR` when the request was
    /// aborted or this was called before.
    #[napi]
    pub async fn response(&self) -> Result<Either<KoonResponse, KoonStreamingResponse>> {
        let receiver = self
            .receiver
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or_else(|| {
                koon_napi_error(KoonError::Body("response() was called before".into(), None))
            })?;
        match receiver.await {
            Ok(Ok(Started::Buffered(response))) => Ok(Either::A(response.into())),
            Ok(Ok(Started::Streaming(response))) => Ok(Either::B(response.into())),
            Ok(Err(error)) => Err(koon_napi_error(error)),
            Err(_) => Err(koon_napi_error(KoonError::Body(
                "the request was aborted".into(),
                None,
            ))),
        }
    }

    /// Cancel the request; nothing happens once `response()` has its value.
    #[napi]
    pub fn abort(&self) {
        self.task.abort();
    }
}

/// A response whose body is read in chunks.
///
/// Its plain values are getter functions rather than `#[napi(readonly)]`
/// fields: napi-derive's field getter borrows the object mutably, while a
/// pending `nextChunk()` holds a shared borrow on a tokio thread.
#[napi(custom_finalize)]
pub struct KoonStreamingResponse {
    status: u16,
    headers: Vec<(String, String)>,
    request_headers: Vec<(String, String)>,
    version: String,
    url: String,
    remote_address: Option<String>,
    tls_resumed: bool,
    connection_reused: bool,
    bytes_sent: u64,
    headers_js: JsCache,
    request_headers_js: JsCache,
    state: StreamState,
}

impl From<koon_core::StreamingResponse> for KoonStreamingResponse {
    fn from(mut response: koon_core::StreamingResponse) -> Self {
        Self {
            status: response.status,
            headers: response.take_headers(),
            request_headers: std::mem::take(&mut response.request_headers),
            version: std::mem::take(&mut response.version),
            url: std::mem::take(&mut response.url),
            remote_address: response.remote_address.take(),
            tls_resumed: response.tls_resumed,
            connection_reused: response.connection_reused,
            bytes_sent: response.bytes_sent(),
            headers_js: JsCache::default(),
            request_headers_js: JsCache::default(),
            state: StreamState::new(response, STREAM_CONSUMED),
        }
    }
}

impl ObjectFinalize for KoonStreamingResponse {
    fn finalize(self, env: Env) -> Result<()> {
        let headers = self.headers_js.release(env);
        headers.and(self.request_headers_js.release(env))
    }
}

#[napi]
impl KoonStreamingResponse {
    #[napi(getter)]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// Alias for `status`.
    #[napi(getter)]
    pub const fn status_code(&self) -> u16 {
        self.status
    }

    #[napi(getter)]
    pub fn headers(&self, env: Env) -> Result<JsUnknown> {
        self.headers_js
            .get_or_init(env, || HeaderArray(self.headers.as_slice()))
    }

    #[napi(getter)]
    pub fn request_headers(&self, env: Env) -> Result<JsUnknown> {
        self.request_headers_js
            .get_or_init(env, || HeaderArray(self.request_headers.as_slice()))
    }

    #[napi(getter)]
    pub fn version(&self) -> String {
        self.version.clone()
    }

    #[napi(getter)]
    pub fn url(&self) -> String {
        self.url.clone()
    }

    #[napi(getter)]
    pub fn remote_address(&self) -> Option<String> {
        self.remote_address.clone()
    }

    #[napi(getter)]
    pub const fn tls_resumed(&self) -> bool {
        self.tls_resumed
    }

    #[napi(getter)]
    pub const fn connection_reused(&self) -> bool {
        self.connection_reused
    }

    #[napi(getter)]
    pub const fn bytes_sent(&self) -> f64 {
        self.bytes_sent as f64
    }

    #[napi]
    pub fn bytes_received(&self) -> f64 {
        self.state.bytes_received() as f64
    }

    /// The next body chunk, or null when the body is complete.
    #[napi]
    pub async fn next_chunk(&self) -> Result<Option<Buffer>> {
        let chunk = self.state.next_chunk().await.map_err(koon_napi_error)?;
        Ok(chunk.map(Buffer::from))
    }

    /// `nextChunk()` where the chunk is there already, which index.js tries first: the chunk, null
    /// at the end of the body, or `undefined` when a read is pending, which `nextChunk()` then
    /// goes on with.
    #[napi(js_name = "_tryNextChunk")]
    pub fn try_next_chunk(&self, env: Env) -> Result<JsUnknown> {
        match self.state.try_next_chunk(runtime()) {
            None => Ok(env.get_undefined()?.into_unknown()),
            Some(Ok(Some(chunk))) => to_js(env, Buffer::from(chunk)),
            Some(Ok(None)) => Ok(env.get_null()?.into_unknown()),
            Some(Err(error)) => Err(koon_napi_error(error)),
        }
    }

    /// Decode the body's Content-Encoding from now on, before the first
    /// read (koonFetch). Returns whether there is anything to decode; the
    /// headers stay as received.
    #[napi(js_name = "_decodeContent")]
    pub fn decode_content(&self) -> Result<bool> {
        self.state.decode_content().map_err(koon_napi_error)
    }

    /// Drop the rest of the body without reading it: the stream is closed
    /// (HTTP/1.1) or reset (HTTP/2, HTTP/3), a pending `nextChunk()` and
    /// every later read reject with `BODY_ERROR`. `for await` calls it when
    /// the loop is left early; koonFetch when its body is cancelled.
    #[napi]
    pub fn cancel(&self) {
        self.state.cancel();
    }

    /// The rest of the body as one Buffer. Consumes the stream.
    #[napi]
    pub async fn collect(&self) -> Result<Buffer> {
        let body = self.state.collect().await.map_err(koon_napi_error)?;
        Ok(body.into())
    }
}

/// A WebSocket connection. The core socket reads and writes under separate
/// locks, so a pending `receive()` does not block `send()` or `close()`.
#[napi]
pub struct KoonWebSocket {
    socket: Arc<koon_core::WebSocket>,
    /// A `receive()` that `_tryReceive()` found not ready.
    parked: Parked<std::result::Result<Option<WsMessage>, KoonError>>,
}

fn ws_message(message: WsMessage) -> KoonWsMessage {
    match message {
        WsMessage::Text(text) => KoonWsMessage {
            is_text: true,
            data: text.into_bytes().into(),
        },
        WsMessage::Binary(data) => KoonWsMessage {
            is_text: false,
            data: data.into(),
        },
    }
}

impl KoonWebSocket {
    fn receive_boxed(&self) -> binding::Boxed<std::result::Result<Option<WsMessage>, KoonError>> {
        let socket = self.socket.clone();
        Box::pin(async move { socket.receive().await })
    }
}

#[napi]
impl KoonWebSocket {
    /// Send a string as a text message or a Buffer as a binary message.
    #[napi]
    pub async fn send(&self, data: Either<String, Buffer>) -> Result<()> {
        match data {
            Either::A(text) => self.socket.send_text(&text).await,
            Either::B(buffer) => self.socket.send_binary(&buffer).await,
        }
        .map_err(koon_napi_error)
    }

    /// The next message, or null once the connection is closed.
    #[napi]
    pub async fn receive(&self) -> Result<Option<KoonWsMessage>> {
        let message = self
            .parked
            .next(|| self.receive_boxed())
            .await
            .map_err(koon_napi_error)?;
        Ok(message.map(ws_message))
    }

    /// `receive()` where the message is there already, which index.js tries first: the message,
    /// null once the connection is closed, or `undefined` when a read is pending, which
    /// `receive()` then goes on with.
    #[napi(js_name = "_tryReceive")]
    pub fn try_receive(&self, env: Env) -> Result<JsUnknown> {
        match self.parked.try_now(runtime(), || self.receive_boxed()) {
            None => Ok(env.get_undefined()?.into_unknown()),
            Some(Ok(Some(message))) => to_js(env, ws_message(message)),
            Some(Ok(None)) => Ok(env.get_null()?.into_unknown()),
            Some(Err(error)) => Err(koon_napi_error(error)),
        }
    }

    #[napi]
    pub async fn close(&self, code: Option<f64>, reason: Option<String>) -> Result<()> {
        let code = code.map(|code| whole_number("code", code)).transpose()?;
        self.socket
            .close(code, reason)
            .await
            .map_err(koon_napi_error)
    }
}

/// A local MITM proxy that forwards intercepted traffic with koon's
/// fingerprinted TLS/HTTP2 stack.
#[napi]
pub struct KoonProxy {
    #[napi(readonly)]
    pub port: u16,
    #[napi(readonly)]
    pub url: String,
    #[napi(readonly)]
    pub ca_cert_path: String,
    handle: binding::ProxyHandle,
}

#[napi]
impl KoonProxy {
    #[napi(factory)]
    pub async fn start(options: Opts<ProxyScope>) -> Result<Self> {
        let config = options
            .into_inner()
            .proxy_config()
            .map_err(koon_napi_error)?;
        let handle = binding::ProxyHandle::start(config)
            .await
            .map_err(koon_napi_error)?;
        Ok(Self {
            port: handle.port,
            url: handle.url.clone(),
            ca_cert_path: handle.ca_cert_path.clone(),
            handle,
        })
    }

    #[napi]
    pub fn ca_cert_pem(&self) -> Buffer {
        self.handle.ca_cert_pem.clone().into()
    }

    /// Stop accepting and close every open connection. Idempotent. A
    /// promise, like `Koon.shutdown()` and Python's `KoonProxy.shutdown()`.
    #[napi]
    pub async fn shutdown(&self) {
        self.handle.shutdown();
    }
}

/// The fingerprint self-test of `koon_core::verify` for one profile, as the
/// report's JSON; index.js parses it for `Koon.verify()`.
#[napi]
pub async fn verify_json(browser: String, options: Opts<VerifyScope>) -> Result<String> {
    let mut options = options.into_inner();
    options
        .set("browser", Value::Text(browser))
        .map_err(option_error)?;
    koon_core::verify::verify_options(options)
        .await
        .map(|report| report.to_json())
        .map_err(koon_napi_error)
}

/// `koon_core::blocked_by` for `blockedBy()` in index.js, which takes the
/// status, headers and URL from the response it is given.
#[napi]
pub fn blocked_by(status: u16, headers: Headers, body: Buffer, url: String) -> Option<String> {
    koon_core::blocked_by(status, &headers.0, &body, &url).map(str::to_owned)
}
