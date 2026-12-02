#include "DarlingCacheControl.h"

#include <stdlib.h>
#include <string.h>

// No dyld dependency, so tests/darling-cache-control.rb compiles this file as it is. No printf family: dyld's _main runs
// before libc's locale state is usable.
namespace dyld3 {
namespace darling {

static char lowered(char c)
{
	return ( (c >= 'A') && (c <= 'Z') ) ? (char)(c - 'A' + 'a') : c;
}

static bool equalsIgnoringCase(const char* value, const char* lowerCaseWord)
{
	for (; (*value != '\0') && (*lowerCaseWord != '\0'); ++value, ++lowerCaseWord) {
		if ( lowered(*value) != *lowerCaseWord )
			return false;
	}
	return (*value == '\0') && (*lowerCaseWord == '\0');
}

const char* parseCacheMode(const char* value, CacheMode* mode)
{
	static const char* const kAuto[] = { "auto", nullptr };
	static const char* const kOn[]   = { "on", "1", "yes", "true", nullptr };
	static const char* const kOff[]  = { "off", "0", "no", "false", nullptr };
	if ( value[0] == '\0' ) {
		*mode = CacheMode::Auto;
		return nullptr;
	}
	struct Spelling { const char* const* words; CacheMode mode; };
	static const Spelling kSpellings[] = { { kAuto, CacheMode::Auto }, { kOn, CacheMode::On }, { kOff, CacheMode::Off } };
	for (const Spelling& spelling : kSpellings) {
		for (const char* const* word = spelling.words; *word != nullptr; ++word) {
			if ( equalsIgnoringCase(value, *word) ) {
				*mode = spelling.mode;
				return nullptr;
			}
		}
	}
	return "expected auto, on, off, 1, 0, yes, no, true or false";
}

// Glob with '*' only. Walks both strings; on a mismatch it backs up to the last '*' and lets it take one more character.
static bool globMatches(const char* pattern, const char* text)
{
	const char* starPattern = nullptr;
	const char* starText = nullptr;
	while ( *text != '\0' ) {
		if ( *pattern == '*' ) {
			starPattern = ++pattern;
			starText = text;
		}
		else if ( *pattern == *text ) {
			++pattern;
			++text;
		}
		else if ( starPattern != nullptr ) {
			pattern = starPattern;
			text = ++starText;
		}
		else {
			return false;
		}
	}
	while ( *pattern == '*' )
		++pattern;
	return *pattern == '\0';
}

static bool entryMatches(const char* entry, const char* path)
{
	if ( strchr(entry, '*') != nullptr )
		return globMatches(entry, path);
	const size_t length = strlen(entry);
	if ( entry[length - 1] == '/' )
		return strncmp(path, entry, length) == 0;
	return strcmp(path, entry) == 0;
}

const char* parseImageSelectors(const char* value, ImageSelectors* out)
{
	const size_t valueLength = strlen(value);
	if ( valueLength > kMaxImageSelectorList )
		return "the list is too long";
	if ( valueLength == 0 ) {
		*out = ImageSelectors();
		return nullptr;
	}
	char* text = (char*)malloc(valueLength + 1);
	const char** entries = (const char**)malloc(kMaxImageSelectors * sizeof(char*));
	if ( (text == nullptr) || (entries == nullptr) ) {
		free(text);
		free(entries);
		return "out of memory";
	}
	memcpy(text, value, valueLength + 1);
	const char* error = nullptr;
	size_t count = 0;
	char* entry = text;
	for (;;) {
		char* colon = strchr(entry, ':');
		if ( colon != nullptr )
			*colon = '\0';
		const size_t length = strlen(entry);
		if ( entry[0] != '/' )		// an empty entry too
			error = "an entry is empty or not an absolute install name";
		else if ( length > kMaxImageSelectorLength )
			error = "an entry is too long";
		else if ( count == kMaxImageSelectors )
			error = "the list has too many entries";
		else {
			for (const char* c = entry; *c != '\0'; ++c) {
				if ( ((unsigned char)*c < 0x20) || (*c == 0x7f) )
					error = "an entry contains a control character";
			}
		}
		if ( error != nullptr )
			break;
		entries[count++] = entry;
		if ( colon == nullptr )
			break;
		entry = colon + 1;
	}
	if ( error != nullptr ) {
		free(text);
		free(entries);
		return error;
	}
	// kept for the life of the process: the entries point into text
	out->entries = entries;
	out->count = count;
	return nullptr;
}

bool imageSelectorsMatch(const ImageSelectors& list, const char* canonicalPath, const char** matched)
{
	if ( canonicalPath == nullptr )
		return false;
	for (size_t i = 0; i != list.count; ++i) {
		if ( entryMatches(list.entries[i], canonicalPath) ) {
			if ( matched != nullptr )
				*matched = list.entries[i];
			return true;
		}
	}
	return false;
}

// Namespace scope, constant initialised: a function-local static would need dyld's C++ runtime guard.
static CacheControl sControl;

CacheControl& cacheControl()
{
	return sControl;
}

ImageOverride imageOverrideFor(const CacheControl& control, const char* canonicalPath, const char** matched)
{
	if ( imageSelectorsMatch(control.fromDarling, canonicalPath, matched) )
		return ImageOverride::FromDarling;
	if ( imageSelectorsMatch(control.fromCache, canonicalPath, matched) )
		return ImageOverride::FromCache;
	return ImageOverride::None;
}

ImageSource decideImageSource(const CacheControl& control, const char* canonicalPath, bool policyServesFromCache,
							  bool existsOnDisk, ImageOverride* why, const char** matched)
{
	const ImageOverride which = imageOverrideFor(control, canonicalPath, matched);
	if ( why != nullptr )
		*why = which;
	switch ( which ) {
		case ImageOverride::FromDarling:
			return existsOnDisk ? ImageSource::Disk : ImageSource::DarlingFileMissing;
		case ImageOverride::FromCache:
			return ImageSource::Cache;
		case ImageOverride::None:
			break;
	}
	return policyServesFromCache ? ImageSource::Cache : ImageSource::Disk;
}

bool imageIsPinnedToCache(const CacheControl& control, const char* canonicalPath, bool policyPins)
{
	switch ( imageOverrideFor(control, canonicalPath, nullptr) ) {
		case ImageOverride::FromDarling:
			return false;
		case ImageOverride::FromCache:
			return true;
		case ImageOverride::None:
			break;
	}
	return policyPins;
}

const char* cacheModeName(CacheMode mode)
{
	switch ( mode ) {
		case CacheMode::On:  return "on";
		case CacheMode::Off: return "off";
		case CacheMode::Auto: break;
	}
	return "auto";
}

const char* imageOverrideName(ImageOverride which)
{
	switch ( which ) {
		case ImageOverride::FromDarling: return "from-darling";
		case ImageOverride::FromCache:   return "from-cache";
		case ImageOverride::None:        break;
	}
	return "none";
}

} // namespace darling
} // namespace dyld3
