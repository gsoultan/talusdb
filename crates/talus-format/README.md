# talus-format

On-disk encodings for TalusDB: integer columns (constant, run-length,
frame-of-reference bit-packing), delta-of-delta timestamps with frame-level
seek, dictionary columns, byte columns with LZ4 or zstd, CRC32C-checked blocks
and data files with a block index. No I/O; no allocation after warm-up.
