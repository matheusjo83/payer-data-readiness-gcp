# DuckDB extension configuration (DUCKDB_EXTENSION_CONFIGS): the three extensions statically linked from the
# verified source archives, never loaded from files. EXT_ROOT is set by build.sh.
duckdb_extension_load(httpfs SOURCE_DIR $ENV{EXT_ROOT}/httpfs)
duckdb_extension_load(postgres_scanner SOURCE_DIR $ENV{EXT_ROOT}/postgres_scanner)
duckdb_extension_load(ducklake SOURCE_DIR $ENV{EXT_ROOT}/ducklake)
