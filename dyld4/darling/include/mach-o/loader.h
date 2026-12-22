/* Constants newer than Darling's SDK header; values from xnu EXTERNAL_HEADERS/mach-o/loader.h */
#include_next <mach-o/loader.h>
#ifndef MH_FILESET
#define MH_FILESET 0xc
#endif
#ifndef PLATFORM_FIRMWARE
#define PLATFORM_FIRMWARE 13
#endif
#ifndef PLATFORM_SEPOS
#define PLATFORM_SEPOS 14
#endif
#ifndef TOOL_LLD
#define TOOL_LLD 4
#endif
#ifndef PLATFORM_VISIONOS
#define PLATFORM_VISIONOS 11
#endif
#ifndef PLATFORM_VISIONOSSIMULATOR
#define PLATFORM_VISIONOSSIMULATOR 12
#endif
#ifndef PLATFORM_UNKNOWN /* cctools include/mach-o/loader.h */
#define PLATFORM_UNKNOWN 0
#endif
