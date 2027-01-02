/*
 * Host test (runs anywhere): the helpers of dyld3/shared-cache/dyld_cache_select.h that name the split cache file of a
 * process: its architecture names, the directory check and the path. tests/split-cache-main-file.py covers the choice
 * between the names on real files. Synthetic data only.
 *
 * c++ -std=c++17 -fsanitize=address,undefined -I dyld3/shared-cache tests/split-cache-select.cpp -o t && ./t
 */
#include <stdio.h>
#include <string.h>
#include <string>
#include "dyld_cache_select.h"

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

static const uint32_t X86_64 = 0x01000007, I386 = 7, ARM64_32 = 0x0200000C;
static const uint32_t ARM64 = kDyldSelectCpuTypeArm64;
static const uint32_t PTRAUTH_ABI_FLAG = 0x80000000;     // CPU_SUBTYPE_PTRAUTH_ABI, a flag bit of the subtype

static std::string pathFor(const char* dir, const char* arch, size_t size = 256, const char** error = nullptr)
{
    char path[512];
    memset(path, 'Z', sizeof(path));
    const char* e = dyld_select_main_file_path(dir, arch, path, size);
    if ( error != nullptr )
        *error = e;
    return (e == nullptr) ? std::string(path) : std::string("");
}

int main()
{
    // the constants written in the header are the Mach-O values
    CHECK(kDyldSelectCpuTypeArm64 == 0x0100000C);                              // CPU_TYPE_ARM64 = CPU_TYPE_ARM (12) | CPU_ARCH_ABI64
    CHECK(kDyldSelectSubtypeArm64All == 0 && kDyldSelectSubtypeArm64V8 == 1 && kDyldSelectSubtypeArm64E == 2);

    // arch names: which architectures have a cache, and in which order they are tried
    const char* names[2] = { nullptr, nullptr };
    CHECK(dyld_select_arch_names(ARM64, kDyldSelectSubtypeArm64E, names) == 1 && !strcmp(names[0], "arm64e"));
    names[0] = names[1] = nullptr;
    CHECK(dyld_select_arch_names(ARM64, kDyldSelectSubtypeArm64All, names) == 2 && !strcmp(names[0], "arm64") && !strcmp(names[1], "arm64e"));
    names[0] = names[1] = nullptr;
    CHECK(dyld_select_arch_names(ARM64, kDyldSelectSubtypeArm64V8, names) == 2 && !strcmp(names[0], "arm64") && !strcmp(names[1], "arm64e"));
    // the pointer authentication ABI flag is not part of the subtype
    names[0] = names[1] = nullptr;
    CHECK(dyld_select_arch_names(ARM64, PTRAUTH_ABI_FLAG | kDyldSelectSubtypeArm64E, names) == 1 && !strcmp(names[0], "arm64e"));
    CHECK(dyld_select_arch_names(ARM64, PTRAUTH_ABI_FLAG | kDyldSelectSubtypeArm64All, names) == 2);
    CHECK(dyld_select_arch_names(ARM64, 3, names) == 0);                      // an unknown arm64 subtype
    CHECK(dyld_select_arch_names(X86_64, 3, names) == 0);
    CHECK(dyld_select_arch_names(I386, 3, names) == 0);
    CHECK(dyld_select_arch_names(ARM64_32, 0, names) == 0);
    CHECK(dyld_select_arch_names(0, 0, names) == 0);

    // directory validation
    CHECK(dyld_select_dir_error(nullptr) && !strcmp(dyld_select_dir_error(nullptr), "no directory given"));
    CHECK(!strcmp(dyld_select_dir_error(""), "the directory is empty"));
    CHECK(!strcmp(dyld_select_dir_error("cache"), "the directory is not an absolute path"));
    CHECK(!strcmp(dyld_select_dir_error("./cache"), "the directory is not an absolute path"));
    CHECK(dyld_select_dir_error("/") == nullptr);
    CHECK(dyld_select_dir_error("/caches/a b") == nullptr);
    CHECK(!strcmp(dyld_select_dir_error("/caches/a\nb"), "the directory path contains a control character"));
    CHECK(!strcmp(dyld_select_dir_error("/caches/a\x1f"), "the directory path contains a control character"));
    CHECK(dyld_select_dir_error("/caches/a\x20") == nullptr);                 // a space is the first character allowed
    CHECK(!strcmp(dyld_select_dir_error("/caches/a\x7f"), "the directory path contains a control character"));
    CHECK(dyld_select_dir_error("/caches/\xc3\xa9") == nullptr);              // bytes above 0x7f are file name bytes
    {
        // 199 is the most that leaves room for "/dyld_shared_cache_arm64e" and a 31-character sub-cache suffix in 256 bytes
        std::string longest = "/" + std::string(198, 'd');
        CHECK(longest.size() == 199 && kDyldSelectMaxDirLength == 199 && dyld_select_dir_error(longest.c_str()) == nullptr);
        std::string tooLong = longest + "d";
        CHECK(!strcmp(dyld_select_dir_error(tooLong.c_str()), "the directory path is too long"));
        // a control character past the limit is not what is reported
        std::string controlAfter = tooLong + "\n";
        CHECK(!strcmp(dyld_select_dir_error(controlAfter.c_str()), "the directory path is too long"));
    }

    // the longest accepted directory leaves room for the main file name and the longest sub-cache suffix in 256 bytes
    {
        std::string longest = "/" + std::string(198, 'd');
        const char* error = nullptr;
        std::string path = pathFor(longest.c_str(), "arm64e", 256, &error);
        CHECK(error == nullptr);
        CHECK(path.size() + 31 < 256);
    }

    // main file path: separator handling, name, termination
    CHECK(pathFor("/caches", "arm64e") == "/caches/dyld_shared_cache_arm64e");
    CHECK(pathFor("/caches/", "arm64") == "/caches/dyld_shared_cache_arm64");
    CHECK(pathFor("/", "arm64e") == "/dyld_shared_cache_arm64e");
    CHECK(pathFor("/a//", "arm64e") == "/a//dyld_shared_cache_arm64e");
    {
        const char* error = nullptr;
        pathFor("rel", "arm64e", 256, &error);
        CHECK(error && !strcmp(error, "the directory is not an absolute path"));
        pathFor(nullptr, "arm64e", 256, &error);
        CHECK(error && !strcmp(error, "no directory given"));
    }
    // exact fit: the path and its terminator fill the buffer, one byte less fails
    {
        const std::string expect = "/caches/dyld_shared_cache_arm64e";
        const char* error = nullptr;
        CHECK(pathFor("/caches", "arm64e", expect.size() + 1, &error) == expect && error == nullptr);
        CHECK(pathFor("/caches", "arm64e", expect.size(), &error) == "" && error && !strcmp(error, "the cache file path is too long"));
        CHECK(pathFor("/caches", "arm64e", 0, &error) == "" && error && !strcmp(error, "the cache file path is too long"));
        // each part is checked: a buffer that holds the directory but not the file name, or not the separator
        CHECK(pathFor("/caches", "arm64e", 8, &error) == "" && error);
        CHECK(pathFor("/caches", "arm64e", 7, &error) == "" && error);
        CHECK(pathFor("/caches", "arm64e", 25, &error) == "" && error);        // fits through "dyld_shared_cache_" only
    }
    // nothing is written past the size given
    {
        char buffer[64];
        memset(buffer, 'Z', sizeof(buffer));
        CHECK(dyld_select_main_file_path("/caches", "arm64e", buffer, 20) != nullptr);
        CHECK(buffer[20] == 'Z' && buffer[63] == 'Z');
    }

    if ( failures == 0 )
        printf("split-cache-select: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
