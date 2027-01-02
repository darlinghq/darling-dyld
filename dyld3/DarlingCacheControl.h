// DARLING per-launch control of the dyld shared cache ("library cache"), read from the environment of the guest process:
//
//   DARLING_DYLD_SHARED_CACHE=auto|on|off   (also 1/0, yes/no, true/false; case-insensitive; unset or empty = auto)
//   DARLING_DYLD_FROM_DARLING=<list>        images that load from the Darling prefix even if the cache or the policy has them
//   DARLING_DYLD_FROM_CACHE=<list>          images that must come from the cache even if the policy would leave them to the disk
//
// A <list> is colon separated; each entry is an absolute canonical install name and is one of: an exact name
// (/usr/lib/libz.1.dylib), a prefix that ends in '/' (/System/Library/Frameworks/), or a glob where '*' matches any run
// of characters, '/' included (/usr/lib/libc++*). Anything else (relative, empty, control character, too long, too many) is refused.
//
// Precedence for one image: FROM_DARLING, then FROM_CACHE, then the policy file (DYLD_SHARED_CACHE_SPLIT_POLICY), then
// today's rule (the disk wins unless the policy serves the image from the cache). The pure parts live here so a host test
// can run them; dyld2.cpp holds the hooks.
#ifndef DarlingCacheControl_h
#define DarlingCacheControl_h

#include <stddef.h>
#include <stdint.h>

namespace dyld3 {
namespace darling {

enum class CacheMode : uint8_t { Auto, On, Off };

// nullptr and *mode set on success, else why the value is refused. An empty value is Auto.
const char* parseCacheMode(const char* value, CacheMode* mode);

const size_t kMaxImageSelectors = 512;
const size_t kMaxImageSelectorLength = 1024;
const size_t kMaxImageSelectorList = 64 * 1024;

// The entries of one list: pointers into a private copy of the value, kept for the life of the process.
struct ImageSelectors {
	const char* const*	entries = nullptr;
	size_t				count = 0;
};

// nullptr and *out filled on success (an empty value is an empty list), else why the value is refused; *out is untouched then.
const char* parseImageSelectors(const char* value, ImageSelectors* out);

// True when canonicalPath is one of the list's entries, a path under one of its prefixes, or matches one of its globs;
// *matched is then the entry (optional).
bool imageSelectorsMatch(const ImageSelectors& list, const char* canonicalPath, const char** matched);

// The three variables, once read. An unset variable leaves the default: Auto and two empty lists.
struct CacheControl {
	CacheMode		mode = CacheMode::Auto;
	ImageSelectors	fromDarling;
	ImageSelectors	fromCache;
};

CacheControl& cacheControl();

enum class ImageOverride : uint8_t { None, FromDarling, FromCache };

// The override that applies to an image, FROM_DARLING first. *matched is the entry that decided (optional).
ImageOverride imageOverrideFor(const CacheControl& control, const char* canonicalPath, const char** matched);

enum class ImageSource : uint8_t {
	Disk,
	Cache,
	DarlingFileMissing,		// forced from Darling, but the file is not in the prefix: the caller halts and names the image
};

// The final choice for a cache image: the override if there is one, else policyServesFromCache (what the policy and
// today's rule chose, see dyld3::chooseSharedCacheLoadSource). existsOnDisk is whether the prefix has the file.
ImageSource decideImageSource(const CacheControl& control, const char* canonicalPath, bool policyServesFromCache,
							  bool existsOnDisk, ImageOverride* why, const char** matched);

// Whether search-path overrides (DYLD_LIBRARY_PATH and the like) are barred from replacing the image: it is served from
// the cache whatever the disk has. policyPins is what the policy decided.
bool imageIsPinnedToCache(const CacheControl& control, const char* canonicalPath, bool policyPins);

// The printable name of a mode and of an override, for the debug lines.
const char* cacheModeName(CacheMode mode);
const char* imageOverrideName(ImageOverride which);

} // namespace darling
} // namespace dyld3

#endif
