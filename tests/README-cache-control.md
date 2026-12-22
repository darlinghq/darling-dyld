# DARLING_DYLD_SHARED_CACHE, DARLING_DYLD_FROM_DARLING, DARLING_DYLD_FROM_CACHE

Per-launch control of the macOS split shared cache and of where single images come from, so one runtime root can serve an app
that needs the cache and an app that must not use it. Set them on the guest command (after `darling shell env ...`), never
on the launcher. Read like `DARLING_DYLD_COLLECT_MISSING`: ignored under `issetugid()` and when the process may not print dyld
variables; a value that cannot be read aborts the launch.

| Variable | Values | Effect |
|----------|--------|--------|
| `DARLING_DYLD_SHARED_CACHE` | `auto` (default, also unset or empty), `on` (`1`, `yes`, `true`), `off` (`0`, `no`, `false`), any case | `off`: no cache is mapped or probed and the policy file is not read, whatever `DYLD_SHARED_CACHE_SPLIT_DIR` and `_POLICY` say; images come from the file system. `on`: abort if no cache was mapped. `auto`: today's behaviour |
| `DARLING_DYLD_FROM_DARLING` | colon-separated list | these images load from the Darling prefix even if the cache or the policy has them; aborts naming the image if the file is not in the prefix |
| `DARLING_DYLD_FROM_CACHE` | colon-separated list | these images must come from the cache even if a file exists in the prefix; every entry must match a cache image or dyld aborts at start up; aborts if no cache is mapped |

A list entry is an absolute canonical install name: an exact name (`/usr/lib/libz.1.dylib`), a prefix ending in `/`, or a glob
where `*` matches any run of characters, `/` included. At most 512 entries, 1024 bytes each, 64 KiB in all.

Precedence for one cache image:

| Order | Source of the decision |
|-------|------------------------|
| 1 | `DARLING_DYLD_FROM_DARLING` |
| 2 | `DARLING_DYLD_FROM_CACHE` |
| 3 | the policy file (`DYLD_SHARED_CACHE_SPLIT_POLICY`) |
| 4 | the built-in rule (the file in the prefix wins unless the image is on the built-in served-from-cache list) |

The same answer decides whether a search path (`DYLD_LIBRARY_PATH` and the like) may replace the image. Only a split cache is
affected: for a process with an old-style cache, or none, the lists change nothing (but `FROM_CACHE` aborts when no cache is mapped,
and `on` too). `FROM_DARLING` looks at the file the load looks at (`<root><name>` with the first root path: the first `DYLD_ROOT_PATH` entry for a simulator program, else `__DARLING_SYSTEM_ROOT`; a file only under another entry, or only at `<name>` itself, does not count), and an exact
entry that is not there, or that is an alias of a cache image, aborts at start up. A prefix or glob entry is not checked at start up: the
first load of a cache image under it that has no file in the prefix aborts the process. Under `DYLD_PRINT_LIBRARIES` dyld prints the
mode and one line per overridden image. Bad values are reported without echoing the value.

Limits: the lists name canonical install names. An image loaded through an alias spelling (`/usr/lib/libz.dylib` for
`/usr/lib/libz.1.dylib`) that has no file of its own in the prefix aborts under `FROM_DARLING` with a message naming both,
even if the canonical file is there; making the decision on the canonical spelling belongs with the layer that unifies the
spellings of a cache path. `FROM_CACHE` and `on` are inherited by child processes; an x86_64 or i386 child has no split mapper
and aborts.

## Host checks

    ruby tests/darling-cache-control.rb          # parser, matcher, precedence matrix; probes on a scratch copy of dyld3/DarlingCacheControl.cpp
    ruby tests/darling-cache-control-wiring.rb   # the hooks of src/dyld2.cpp compiled with the real parser; probes + pins on a scratch copy
    ruby tests/shared-cache-precedence-wiring.rb # the real loadPhase5load and the loadPhase1 pin with FROM_DARLING / FROM_CACHE

`tests/darling-cache-control-host.cpp` is the program the first script builds. A guest check needs a real split cache and a
runtime root; it is not part of this change.
