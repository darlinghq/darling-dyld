// Host test of the restricted-process decision; compiled by tests/restricted-env.rb around the production functions
// it extracts from src/dyld2.cpp into extracted_prod.inc.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define TARGET_OS_OSX 1
#define TARGET_OS_SIMULATOR 0
#define TARGET_OS_IPHONE 0
#define DARLING 1

// what the functions read and write
static struct {
	bool allowAtPaths, allowEnvVarsPrint, allowEnvVarsPath, allowEnvVarsSharedCache, allowClassicFallbackPaths,
		allowInsertFailures, allowInterposing;
} gLinkContext;
static struct { const char** DYLD_FALLBACK_FRAMEWORK_PATH; const char** DYLD_FALLBACK_LIBRARY_PATH; } sEnv;
static char sLoadingCrashMessage[256] = "";
static bool sSkipMain;
static const char* sExecPath;
static struct { bool sealImages, snapshotImages; } sDarlingCodeSigning;

struct macho_header {};
static bool sRestrictSegment;
static int sSetugid;
static mode_t sMode;
static bool sEnforceHardened;

static bool hasRestrictedSegment(const macho_header*) { return sRestrictSegment; }
extern "C" int issetugid() { return sSetugid; }
static uint64_t hexToUInt64(const char* s, const char**) { return strtoull(s, nullptr, 16); }
static const char* _simple_getenv(const char* envp[], const char* name)
{
	size_t n = strlen(name);
	for (; *envp != nullptr; ++envp) {
		if (strncmp(*envp, name, n) == 0 && (*envp)[n] == '=')
			return &(*envp)[n + 1];
	}
	return nullptr;
}
namespace dyld3 {
	static int stat(const char*, struct stat* sb) { sb->st_mode = sMode; return 0; }
	static bool internalInstall() { return false; }
	struct BootArgs { static bool enableDyldTestMode() { return false; } };
}
#define BUILD_FOR_TESTING 0
enum { dserver_code_signing_policy_off, dserver_code_signing_policy_enforce };
struct dserver_system_config_t { int code_signing_policy; bool seal_images; };
static int __darling_get_system_config(dserver_system_config_t* c)
{
	c->code_signing_policy = sEnforceHardened ? dserver_code_signing_policy_enforce : dserver_code_signing_policy_off;
	c->seal_images = false;
	return 0;
}
#define CS_OPS_STATUS 0
#define CS_RUNTIME 0x10000
#define CS_GET_TASK_ALLOW 0x4
#define CS_RESTRICT 0x800
#define CS_REQUIRE_LV 0x2000
#define CSR_ALLOW_TASK_FOR_PID 0
static int csops(int, int, void* flags, size_t) { *(uint32_t*)flags = sEnforceHardened ? CS_RUNTIME : 0; return 0; }
static int csr_check(int) { return 0; }
static bool darlingHasTrueEntitlement(const char*) { return false; }
static void halt(const char* m) { puts(m); exit(1); }

#include "extracted_prod.inc"

static int failures;
static void check(const char* name, bool restrictSegment, int setugid, mode_t mode, bool enforceHardened, bool restricted)
{
	sRestrictSegment = restrictSegment;
	sSetugid = setugid;
	sMode = S_IFREG | mode;
	sEnforceHardened = enforceHardened;
	const char* vars[] = { "DYLD_INSERT_LIBRARIES=/x", "HOME=/h", "DYLD_LIBRARY_PATH=/y", "LD_LIBRARY_PATH=/z",
		"LAST=1", nullptr, "executable_path=/p", "second=2", nullptr, nullptr, nullptr, nullptr };
	const char** envp = vars;
	const char** apple = &vars[6];
	sExecPath = "/p";
	gLinkContext = {};
	configureProcessRestrictions(nullptr, envp);
	bool pruned = !gLinkContext.allowEnvVarsPrint && !gLinkContext.allowEnvVarsPath && !gLinkContext.allowEnvVarsSharedCache;
	if (pruned)
		pruneEnvironmentVariables(envp, &apple);

	bool ok;
	if (restricted) {
		ok = pruned && !gLinkContext.allowAtPaths && !gLinkContext.allowClassicFallbackPaths
			&& !gLinkContext.allowInsertFailures && gLinkContext.allowInterposing
			&& !strcmp(envp[0], "HOME=/h") && !strcmp(envp[1], "LAST=1") && envp[2] == nullptr
			&& apple == &envp[3] && !strcmp(apple[0], "executable_path=/p") && !strcmp(apple[1], "second=2")
			&& apple[2] == nullptr;
	}
	else if (enforceHardened) {
		// the hardened runtime rule, unchanged
		ok = pruned && gLinkContext.allowAtPaths && gLinkContext.allowClassicFallbackPaths && gLinkContext.allowInsertFailures;
	}
	else {
		ok = !pruned && gLinkContext.allowAtPaths && gLinkContext.allowEnvVarsPath && gLinkContext.allowEnvVarsPrint
			&& gLinkContext.allowEnvVarsSharedCache && gLinkContext.allowClassicFallbackPaths
			&& gLinkContext.allowInsertFailures && gLinkContext.allowInterposing && !strcmp(envp[0], "DYLD_INSERT_LIBRARIES=/x");
	}
	printf("%s %s\n", ok ? "ok" : "FAIL", name);
	failures += !ok;
}

int main()
{
	check("normal program", false, 0, 0755, false, false);
	check("sticky bit only", false, 0, 01755, false, false);
	check("__RESTRICT section", true, 0, 0755, false, true);
	check("set-user-ID program", false, 0, 04755, false, true);
	check("set-group-ID program", false, 0, 02755, false, true);
	check("issetugid()", false, 1, 0755, false, true);
	check("hardened under enforce", false, 0, 0755, true, false);
	check("set-user-ID and hardened under enforce", false, 0, 04755, true, true);
	return failures != 0;
}
