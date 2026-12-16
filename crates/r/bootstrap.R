core <- file.path("..", "core")
workspace <- file.path("..", "..", "Cargo.toml")
dest <- file.path("src", "rust", "vendor", "koon-core")

if (file.exists(file.path(core, "Cargo.toml")) && file.exists(workspace)) {
  write_if_changed <- function(lines, path) {
    if (!file.exists(path) || !identical(readLines(path, warn = FALSE), lines)) {
      dir.create(dirname(path), recursive = TRUE, showWarnings = FALSE)
      writeLines(lines, path)
    }
  }

  copy_if_changed <- function(src, dst) {
    if (!file.exists(dst) || unname(tools::md5sum(src)) != unname(tools::md5sum(dst))) {
      dir.create(dirname(dst), recursive = TRUE, showWarnings = FALSE)
      file.copy(src, dst, overwrite = TRUE, copy.date = TRUE)
    }
  }

  from <- list.files(file.path(core, "src"), recursive = TRUE, all.files = TRUE)
  to <- list.files(file.path(dest, "src"), recursive = TRUE, all.files = TRUE)
  unlink(file.path(dest, "src", setdiff(to, from)))
  for (f in from) {
    copy_if_changed(file.path(core, "src", f), file.path(dest, "src", f))
  }
  for (f in c("public_suffixes.txt", "public_suffix_rules.txt")) {
    copy_if_changed(file.path(core, "data", f), file.path(dest, "data", f))
  }

  ws <- readLines(workspace, warn = FALSE)
  start <- grep("^\\[workspace\\.package\\]", ws)
  tables <- grep("^\\[", ws)
  end <- min(c(tables[tables > start], length(ws) + 1)) - 1
  pkg <- grep("^[a-z-]+ *= *", ws[(start + 1):end], value = TRUE)
  values <- setNames(sub("^[a-z-]+ *= *", "", pkg), sub(" *=.*", "", pkg))

  manifest <- readLines(file.path(core, "Cargo.toml"), warn = FALSE)
  for (key in names(values)) {
    manifest <- sub(sprintf("^%s\\.workspace *= *true", key), sprintf("%s = %s", key, values[[key]]), manifest)
  }
  stopifnot(!any(grepl("^[a-z-]+\\.workspace *= *true", manifest)))
  lints <- grep("^\\[lints\\]", manifest)
  if (length(lints) == 1 && grepl("^workspace *= *true", manifest[lints + 1])) {
    manifest <- manifest[-c(lints, lints + 1)]
  }
  write_if_changed(manifest, file.path(dest, "Cargo.toml"))
}
