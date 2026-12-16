pub mod config;

pub use config::{
    ConnectionPing, DataFraming, HeaderCompression, HeadersPriority, Http2Config, PriorityFrame,
    PseudoHeader, SettingId, StreamDep, WindowUpdateRule,
};
