cargo = find_program('cargo', required: true)

# Adjust 'debug' to 'release' if your workspace or build type builds release artifacts
cli_target_dir = meson.current_build_dir() / 'cargo-target'
cli_built_bin = cli_target_dir / 'debug' / 'portwatch-cli'

portwatch_cli = custom_target(
  'portwatch-cli',
  build_by_default: true,
  build_always_stale: true,
  output: 'portwatch-cli',
  console: true,
  install: true,
  install_dir: get_option('bindir'),
  command: [
    'sh', '-c',
    'CARGO_TARGET_DIR="$1" "$2" build -p portwatch-cli --manifest-path "$3" && cp "$4" "$5"',
    'sh',
    cli_target_dir,
    cargo.full_path(),
    meson.project_source_root() / 'Cargo.toml',
    cli_built_bin,
    '@OUTPUT@',
  ],
)