// Host test of when dyld registers an image's code signature. It compiles the
// production code that tests/skip-off-signature.rb cuts out of src/dyld2.cpp
// and src/ImageLoaderMachO.cpp against stand-ins for darlingserver and fcntl.
#include <cstdint>
#include <cstdio>
#include <cerrno>
#include <cstddef>

#define DARLING 1
#define TARGET_OS_OSX 1
#define TARGET_OS_SIMULATOR 0
#define DYLD_PACKED_VERSION(major, minor, tiny) (((major) << 16) | ((minor) << 8) | (tiny))
#ifndef EBADEXEC
#define EBADEXEC 85
#endif

enum { dserver_code_signing_policy_off, dserver_code_signing_policy_warn, dserver_code_signing_policy_enforce };
struct dserver_system_config_t { uint32_t code_signing_policy; uint32_t seal_images; };
enum { CS_OPS_STATUS = 0, CS_RUNTIME = 0x10000, CS_GET_TASK_ALLOW = 0x4, CS_REQUIRE_LV = 0x2000 };
// also names for the restriction checks some versions of the policy function make
enum { AMFI_DYLD_INPUT_PROC_HAS_RESTRICT_SEG = 2, AMFI_DYLD_INPUT_PROC_HAS_SET_ID_BIT = 4 };
enum {
	AMFI_DYLD_OUTPUT_ALLOW_AT_PATH = 1, AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS = 2,
	AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE = 4, AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS = 8,
	AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS = 16, AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION = 32,
	AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING = 64,
};
enum { F_ADDFILESIGS_RETURN = 97, F_CHECK_LV = 98 };
struct fsignatures_t { long long fs_file_start; void* fs_blob_start; size_t fs_blob_size; };
struct fchecklv { long long lv_file_start; size_t lv_error_message_size; void* lv_error_message; };
struct linkedit_data_command { uint32_t dataoff; uint32_t datasize; };

// what darlingserver answers
static struct {
	dserver_system_config_t config;
	int configResult;
	uint32_t processPolicy;
} server;
static int signatureQueries, libraryValidationChecks, policyQueries;

static int __darling_get_system_config(dserver_system_config_t* config) { *config = server.config; return server.configResult; }
static uint32_t cs_own_policy(void) { ++policyQueries; return server.processPolicy; }
static int csops(int, unsigned int, void* flags, size_t) { *static_cast<uint32_t*>(flags) = 0; return 0; }
static bool darlingHasTrueEntitlement(const char*) { return false; }
static int issetugid(void) { return 0; }
static int fcntl(int, int cmd, void* argument)
{
	if ( cmd == F_CHECK_LV ) {
		++libraryValidationChecks;
		return 0;
	}
	++signatureQueries;
	if ( server.processPolicy == dserver_code_signing_policy_enforce ) {
		errno = EBADEXEC;	// the image under test has a signature that is not valid
		return -1;
	}
	static_cast<fsignatures_t*>(argument)->fs_file_start = 4096;
	return 0;
}

namespace dyld3 { struct ScopedTimer { ScopedTimer(int, int, int, int) {} }; }
#define DBG_DYLD_TIMING_ATTACH_CODESIGNATURE 0
struct Thrown {};
namespace dyld {
	static void throwf(const char*, ...) { throw Thrown(); }
	static void log(const char*, ...) {}
	bool darlingSealImages();
	bool darlingSkipsCodeSignatures();
}

#include "signing_state.inc"
#include "policy_self.inc"

struct ImageLoaderMachO {
	struct LinkContext { bool verboseCodeSignatures = false; };
	uint64_t fCoveredCodeLength = 0;
	void disableCoverageCheck() { fCoveredCodeLength = UINT64_MAX; }
	uint32_t sdkVersion() const { return DYLD_PACKED_VERSION(26, 0, 0); }
	const char* getPath() const { return "image"; }
	void loadCodeSignature(const struct linkedit_data_command* codeSigCmd, int fd, uint64_t offsetInFatFile, const LinkContext& context);
};

#include "load_code_signature.inc"

static int failures;
static const char* current;
static void expect(bool ok, const char* what)
{
	if ( !ok ) {
		printf("FAIL %s: %s\n", current, what);
		++failures;
	}
}

static void start(const char* name, uint32_t configPolicy, uint32_t processPolicy, uint32_t seal, int configResult, bool readConfig = true)
{
	current = name;
	server = { { configPolicy, seal }, configResult, processPolicy };
	sDarlingCodeSigning = {};
	if ( readConfig ) {
		uint64_t output = 0;
		amfi_check_dyld_policy_self(0, &output);
	}
	signatureQueries = libraryValidationChecks = policyQueries = 0;
}

// loads one image; returns false if dyld refused it
static bool load(ImageLoaderMachO& image, bool isSigned = true)
{
	linkedit_data_command command = { 4096, 64 };
	try {
		image.loadCodeSignature(isSigned ? &command : nullptr, 3, 0, ImageLoaderMachO::LinkContext());
	}
	catch (const Thrown&) {
		return false;
	}
	return true;
}

static void expectRegistered(uint64_t covered)
{
	ImageLoaderMachO image;
	expect(load(image), "the image loads");
	expect(signatureQueries == 1, "the signature is registered");
	expect(libraryValidationChecks == 1, "library validation is asked");
	expect(image.fCoveredCodeLength == covered, "the covered length is what the fcntl answered");
}

int main()
{
	const uint32_t off = dserver_code_signing_policy_off;
	const uint32_t warn = dserver_code_signing_policy_warn;
	const uint32_t enforce = dserver_code_signing_policy_enforce;

	start("off", off, off, 0, 0);
	ImageLoaderMachO image;
	expect(load(image), "the image loads");
	expect(signatureQueries == 0, "no signature is registered");
	expect(libraryValidationChecks == 1, "library validation is still asked");
	expect(image.fCoveredCodeLength == UINT64_MAX, "coverage is not checked, as without a signature");

	start("off, unsigned image", off, off, 0, 0);
	ImageLoaderMachO unsignedImage;
	expect(load(unsignedImage, false), "the image loads");
	expect(signatureQueries == 0 && policyQueries == 0, "darlingserver is not asked");

	start("warn", warn, warn, 0, 0);
	expectRegistered(4096);

	start("enforce", enforce, enforce, 0, 0);
	ImageLoaderMachO refused;
	expect(!load(refused), "an invalid signature is refused");
	expect(signatureQueries == 1, "the signature is registered");

	start("sealed images", off, off, 1, 0);
	expectRegistered(4096);

	start("the configuration cannot be read", off, off, 0, -5);
	expectRegistered(4096);

	start("the configuration was not read yet", off, off, 0, 0, false);
	expectRegistered(4096);

	start("the process started under enforce, the configuration is off now", off, enforce, 0, 0);
	ImageLoaderMachO older;
	expect(!load(older), "an invalid signature is refused");

	start("the process started under warn, the configuration is off now", off, warn, 0, 0);
	expectRegistered(4096);

	start("the process started under off, the configuration warns now", warn, off, 0, 0);
	expectRegistered(4096);

	if ( failures != 0 )
		return 1;
	printf("PASS\n");
	return 0;
}
