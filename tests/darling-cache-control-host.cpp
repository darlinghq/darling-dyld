// Host checks for dyld3/DarlingCacheControl.cpp (see tests/darling-cache-control.rb): the mode parser, the list parser, the
// matcher and the precedence matrix. The file is compiled as it is; nothing is stubbed.
#include "DarlingCacheControl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>

using namespace dyld3::darling;

static int failures = 0;
#define CHECK(cond) do { if ( !(cond) ) { printf("FAIL line %d: %s\n", __LINE__, #cond); ++failures; } } while (0)

static ImageSelectors parsed(const char* value)
{
	ImageSelectors list;
	const char* error = parseImageSelectors(value, &list);
	if ( error != nullptr ) {
		printf("FAIL unexpected refusal of '%s': %s\n", value, error);
		++failures;
	}
	return list;
}

static bool refused(const std::string& value)
{
	ImageSelectors list;
	list.count = 7;		// must stay as it was
	const char* error = parseImageSelectors(value.c_str(), &list);
	return (error != nullptr) && (list.count == 7) && (list.entries == nullptr);
}

static bool matches(const char* value, const char* path)
{
	ImageSelectors list = parsed(value);
	return imageSelectorsMatch(list, path, nullptr);
}

int main()
{
	// ---- the mode ----
	struct { const char* text; CacheMode mode; } accepted[] = {
		{ "auto", CacheMode::Auto }, { "AUTO", CacheMode::Auto }, { "", CacheMode::Auto },
		{ "on", CacheMode::On }, { "ON", CacheMode::On }, { "1", CacheMode::On }, { "yes", CacheMode::On }, { "Yes", CacheMode::On }, { "true", CacheMode::On }, { "TRUE", CacheMode::On },
		{ "off", CacheMode::Off }, { "Off", CacheMode::Off }, { "0", CacheMode::Off }, { "no", CacheMode::Off }, { "NO", CacheMode::Off }, { "false", CacheMode::Off }, { "False", CacheMode::Off },
	};
	for (const auto& a : accepted) {
		CacheMode mode = (a.mode == CacheMode::Off) ? CacheMode::On : CacheMode::Off;	// anything but the expected value
		const char* error = parseCacheMode(a.text, &mode);
		if ( (error != nullptr) || (mode != a.mode) ) {
			printf("FAIL mode '%s'\n", a.text);
			++failures;
		}
	}
	for (const char* bad : { "maybe", "2", "-1", "on ", " on", "o", "of", "offf", "autoo", "tru", "y", "n", "t", "f", "enabled", "disabled", "on\n" }) {
		CacheMode mode = CacheMode::Auto;
		CHECK(parseCacheMode(bad, &mode) != nullptr);
		CHECK(mode == CacheMode::Auto);		// a refused value changes nothing
	}

	// ---- list syntax: every shape accepted ----
	CHECK(parsed("").count == 0);
	CHECK(parsed("/usr/lib/libz.1.dylib").count == 1);
	CHECK(parsed("/a:/b:/c").count == 3);
	CHECK(parsed("/System/Library/Frameworks/").count == 1);
	CHECK(parsed("/usr/lib/libc++*").count == 1);
	CHECK(parsed("/").count == 1);
	CHECK(parsed("/*").count == 1);
	CHECK(parsed("/a:/a").count == 2);		// a duplicate is harmless
	CHECK(strcmp(parsed("/x:/y").entries[1], "/y") == 0);
	{
		std::string many;						// the cap itself is accepted
		for (size_t i = 0; i != kMaxImageSelectors; ++i)
			many += (i ? ":/n" : "/n") + std::to_string(i);
		CHECK(parsed(many.c_str()).count == kMaxImageSelectors);
		CHECK(refused(many + ":/one-more"));
	}
	{
		const std::string longest = "/" + std::string(kMaxImageSelectorLength - 1, 'a');
		CHECK(parsed(longest.c_str()).count == 1);
		CHECK(refused(longest + "a"));
		CHECK(refused("/ok:" + longest + "a"));
	}
	{
		std::string big = "/";					// the whole value is capped too: 66 entries of 1000 bytes
		for (size_t i = 0; i != 66; ++i)
			big += std::string(1000, 'a') + ":/";
		CHECK(big.size() > kMaxImageSelectorList);
		CHECK(refused(big));
	}

	// ---- list syntax: every shape refused ----
	CHECK(refused(":"));
	CHECK(refused("/a:"));
	CHECK(refused(":/a"));
	CHECK(refused("/a::/b"));
	CHECK(refused("a"));
	CHECK(refused("usr/lib/libz.1.dylib"));
	CHECK(refused("./usr/lib/libz.1.dylib"));
	CHECK(refused("*"));
	CHECK(refused("*/libz.dylib"));
	CHECK(refused("@rpath/libz.dylib"));
	CHECK(refused("/a:b"));
	CHECK(refused(" /a"));
	CHECK(refused(std::string("/a\tb")));
	CHECK(refused(std::string("/a\nb")));
	CHECK(refused(std::string("/a\x7f")));
	CHECK(refused(std::string("/a\x01")));

	// ---- matching ----
	CHECK(matches("/usr/lib/libz.1.dylib", "/usr/lib/libz.1.dylib"));
	CHECK(!matches("/usr/lib/libz.1.dylib", "/usr/lib/libz.1.dylibx"));		// exact means exact
	CHECK(!matches("/usr/lib/libz.1.dylib", "/usr/lib/libz.1.dyli"));
	CHECK(!matches("/usr/lib/libz.1.dylib", "/usr/lib/libz.1.dylib/"));
	CHECK(!matches("/usr/lib/libz.1.dylib", "/usr/lib/libz.dylib"));
	CHECK(matches("/System/Library/Frameworks/", "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"));
	CHECK(!matches("/System/Library/Frameworks/", "/System/Library/Frameworksx/AppKit"));	// the slash is the boundary
	CHECK(!matches("/System/Library/Frameworks/", "/System/Library/Frameworks"));
	CHECK(!matches("/System/Library/Frameworks/", "/usr/lib/libz.1.dylib"));
	CHECK(matches("/", "/anything/at/all"));
	CHECK(matches("/usr/lib/libc++*", "/usr/lib/libc++.1.dylib"));
	CHECK(matches("/usr/lib/libc++*", "/usr/lib/libc++abi.dylib"));
	CHECK(matches("/usr/lib/libc++*", "/usr/lib/libc++"));					// '*' matches nothing too
	CHECK(!matches("/usr/lib/libc++*", "/usr/lib/libc+.dylib"));
	CHECK(!matches("/usr/lib/libc++*", "/usr/lib/liba.dylib"));
	CHECK(matches("/usr/lib/*.dylib", "/usr/lib/libz.1.dylib"));
	CHECK(!matches("/usr/lib/*.dylib", "/usr/lib/libz.1.dylib.bak"));
	CHECK(matches("/usr/*/libz*", "/usr/lib/system/libz.1.dylib"));			// '*' crosses '/'
	CHECK(matches("/a*b*c", "/aXXbYYc"));
	CHECK(matches("/a*b*c", "/abc"));
	CHECK(matches("/a*b*c", "/abbbc"));
	CHECK(!matches("/a*b*c", "/aXXbYY"));
	CHECK(matches("/a**b", "/ab"));
	CHECK(matches("/*", "/x"));
	CHECK(!matches("/*x", "/y"));
	CHECK(matches("/a*ab", "/aaab"));										// needs backtracking
	CHECK(matches("/*aab", "/aaaab"));
	CHECK(!matches("/*aab", "/aaaba"));
	CHECK(matches("/x/[y]?", "/x/[y]?"));									// only '*' is special
	CHECK(!matches("/x/[y]?", "/x/yz"));
	CHECK(matches("/z:/usr/lib/", "/z"));										// any entry of the list
	CHECK(matches("/z:/usr/lib/", "/usr/lib/libz.1.dylib"));
	CHECK(!matches("/z:/usr/lib/", "/w"));
	{
		ImageSelectors list = parsed("/p/:/g*h:/exact");
		const char* hit = nullptr;
		CHECK(imageSelectorsMatch(list, "/gxh", &hit) && strcmp(hit, "/g*h") == 0);
		CHECK(imageSelectorsMatch(list, "/p/q", &hit) && strcmp(hit, "/p/") == 0);
		CHECK(imageSelectorsMatch(list, "/exact", &hit) && strcmp(hit, "/exact") == 0);
		CHECK(!imageSelectorsMatch(list, nullptr, &hit));
		CHECK(!imageSelectorsMatch(ImageSelectors(), "/p/q", &hit));
	}
	{
		std::string manyStars = "/";			// a pattern that is quadratic with naive backtracking stays quick
		for (int i = 0; i != 200; ++i)
			manyStars += "a*";
		manyStars += "b";
		CHECK(!matches(manyStars.c_str(), ("/" + std::string(4000, 'a')).c_str()));
	}

	// ---- the precedence matrix: FROM_DARLING, then FROM_CACHE, then the policy ----
	// images: A in FROM_DARLING only, B in FROM_CACHE only, C in both, D in neither
	CacheControl control;
	control.fromDarling = parsed("/img/a:/img/c");
	control.fromCache = parsed("/img/b:/img/c");
	const char* images[] = { "/img/a", "/img/b", "/img/c", "/img/d" };
	for (const char* image : images) {
		for (int policyCache = 0; policyCache != 2; ++policyCache) {
			for (int exists = 0; exists != 2; ++exists) {
				const std::string name = image;
				ImageSource want;
				ImageOverride wantWhy;
				if ( (name == "/img/a") || (name == "/img/c") ) {		// FROM_DARLING wins, also over FROM_CACHE (c)
					wantWhy = ImageOverride::FromDarling;
					want = exists ? ImageSource::Disk : ImageSource::DarlingFileMissing;
				}
				else if ( name == "/img/b" ) {
					wantWhy = ImageOverride::FromCache;
					want = ImageSource::Cache;
				}
				else {
					wantWhy = ImageOverride::None;
					want = policyCache ? ImageSource::Cache : ImageSource::Disk;
				}
				ImageOverride why = ImageOverride::FromCache;
				const char* entry = nullptr;
				const ImageSource got = decideImageSource(control, image, policyCache, exists, &why, &entry);
				if ( (got != want) || (why != wantWhy) || ((wantWhy == ImageOverride::None) != (entry == nullptr)) ) {
					printf("FAIL decide %s policyCache=%d exists=%d\n", image, policyCache, exists);
					++failures;
				}
				// pinning: only the override or the policy, never the disk
				const bool wantPinned = (wantWhy == ImageOverride::FromDarling) ? false : (wantWhy == ImageOverride::FromCache) ? true : (policyCache != 0);
				if ( imageIsPinnedToCache(control, image, policyCache) != wantPinned ) {
					printf("FAIL pinned %s policy=%d\n", image, policyCache);
					++failures;
				}
			}
		}
	}
	// no override at all: the policy decides, whatever the disk has (the rule dyld had before these variables)
	CacheControl none;
	for (int policyCache = 0; policyCache != 2; ++policyCache) {
		for (int exists = 0; exists != 2; ++exists) {
			CHECK(decideImageSource(none, "/img/a", policyCache, exists, nullptr, nullptr) == (policyCache ? ImageSource::Cache : ImageSource::Disk));
			CHECK(imageIsPinnedToCache(none, "/img/a", policyCache) == (policyCache != 0));
		}
	}
	CHECK(none.mode == CacheMode::Auto);
	CHECK(imageOverrideFor(control, nullptr, nullptr) == ImageOverride::None);
	CHECK(&cacheControl() == &cacheControl());
	CHECK(cacheControl().mode == CacheMode::Auto);
	CHECK(cacheControl().fromDarling.count == 0 && cacheControl().fromCache.count == 0);
	CHECK(strcmp(cacheModeName(CacheMode::Off), "off") == 0 && strcmp(cacheModeName(CacheMode::On), "on") == 0 && strcmp(cacheModeName(CacheMode::Auto), "auto") == 0);
	CHECK(strcmp(imageOverrideName(ImageOverride::FromDarling), "from-darling") == 0 && strcmp(imageOverrideName(ImageOverride::FromCache), "from-cache") == 0);

	if ( failures != 0 ) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	puts("RESULT ok");
	return 0;
}
