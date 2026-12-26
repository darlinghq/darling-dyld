# Known issues

- tests/split-cache-policy-alias.rb strcpy's fixture paths into `char names[2][200]` (around lines 162 and 216), which overflows when TMPDIR is long; the test fails on its base for that reason. Not fixed here; size the buffers from the path.
