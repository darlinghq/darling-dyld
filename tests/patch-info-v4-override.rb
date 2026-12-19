# overridePatchGotSlots of DyldSharedCache on the synthetic patch cache (tests/gen-split-cache-fixture.py --variant
# patch): the coalesced GOT slots of an exporter are overwritten with the stub resolver's addresses, signed as the
# slot's flags say. Every written slot is checked with the PAC instructions themselves (autia/autda with the
# process's own keys, a modifier decoded here from the manifest, not by the reader), every other word of the GOT
# mapping must be byte-identical, and the DATA_CONST mapping must be read-only before, writable only between the
# first write and the return, and read-only again afterwards. Needs an arm64 Linux host with pointer
# authentication (SKIP otherwise). No Apple cache content is used.
# Usage: ruby tests/patch-info-v4-override.rb [checkout] [base-address]
require 'tmpdir'
require 'open3'
require 'rbconfig'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
base = ARGV.fetch(1, '0x180000000')
require_relative 'split-cache-harness'
require_relative 'patch-fixture-program'

HWCAP_PACA = 1 << 30
host_hwcap = File.binread('/proc/self/auxv').unpack('Q*').each_slice(2).find { |type, _| type == 16 }&.last.to_i
unless RbConfig::CONFIG['host_cpu'] =~ /aarch64|arm64/ && (host_hwcap & HWCAP_PACA) != 0
  puts 'SKIP patch-info-v4-override: this host has no pointer authentication (arm64 Linux with PAC is required)'
  exit 0
end

OVERRIDE_MAIN = <<~CPP
  __attribute__((target("arch=armv8.3-a"))) static uint64_t authenticate(int isData, uint64_t value, uint64_t modifier) {
    if (isData) asm("autda %0, %1" : "+r"(value) : "r"(modifier)); else asm("autia %0, %1" : "+r"(value) : "r"(modifier));
    return value;
  }
  // A hardware that traps on a failed authentication (FPAC) kills the child, which counts as a failed authentication.
  static bool authenticates(int isData, uint64_t value, uint64_t modifier, uint64_t target) {
    fflush(stdout);
    pid_t pid = fork(); assert(pid >= 0);
    if (pid == 0) _exit(authenticate(isData, value, modifier) == target ? 0 : 1);
    int status = 0; assert(waitpid(pid, &status, 0) == pid);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
  }
  static std::string permissions(uint64_t address) {
    FILE *maps = fopen("/proc/self/maps", "r"); assert(maps);
    char line[512]; std::string perms = "unmapped";
    while (fgets(line, sizeof line, maps)) {
      unsigned long long start, end; char p[8];
      if (sscanf(line, "%llx-%llx %7s", &start, &end, p) == 3 && address >= start && address < end) { perms = p; break; }
    }
    fclose(maps); return perms;
  }
  static uint64_t stubAddress(const std::string &symbol) {
    static const std::map<std::string, uint64_t> stubs = {{"_alpha", 0x111100001000ull}, {"_gamma", 0x111100002000ull}, {"_delta_data", 0x111100003000ull},
      {"_bravo", 0x111100004000ull}, {"_unexplained", 0x111100006000ull}, {"_OBJC_CLASS_$_beta", 0x111100005000ull}, {"_plain_only", 0x111100007000ull}};   // _charlie has none: missing; _beta is of an export kind that is not understood (2 in the modes that need it), or kind 1 / 8 in mainKind1 / mainKind8
    auto it = stubs.find(symbol); return it == stubs.end() ? 0 : it->second;
  }
  static int (^allClients)(uint32_t) = ^int(uint32_t) { return DyldSharedCache::kPlainClientPatch; };
  struct Snapshot { std::vector<uint64_t> words; };
  static void poke(uint64_t address, unsigned bytes, uint64_t value);
  // Sets the export kind (bits 28-31 of the name word) of a fixture export; returns the kind it had.
  static uint32_t setKind(const Fixture &f, const char *name, uint32_t kind) {
    size_t i = 0; while (f.exports[i].name != name) ++i;
    const uint64_t nameWord = f.arrays.at("imageExports").first + 8 * i + 4;
    uint32_t nameKind; memcpy(&nameKind, (void *)nameWord, 4);
    poke(nameWord, 4, (nameKind & 0x0fffffffu) | (kind << 28));
    return nameKind >> 28;
  }
  static Snapshot snapshot(const Fixture &f) {
    Snapshot s; const uint64_t *p = (const uint64_t *)f.gotMapAddr;
    for (uint64_t i = 0; i < f.gotMapSize / 8; ++i) s.words.push_back(p[i]);
    return s;
  }
  static uint64_t word(const Snapshot &s, const Fixture &f, uint64_t slot) { return s.words[(slot - f.gotMapAddr) / 8]; }
  static uint64_t *slotPtr(uint64_t slot) { return (uint64_t *)slot; }
  // The encoding of a plain location, decoded here from the flags word (not by the reader): what the written pointer must carry.
  struct Decoded { bool auth, addrDiv, keyData, explained; unsigned disc, addend, high7; };
  // The table's record of a plain location (client-relative offset, flags), found by the slot it lands on.
  static uint64_t plainLocationRecord(const Fixture &f, const Plain &p) {
    const uint64_t locations = f.arrays.at("locations").first, clientImage = f.images[p.client].first;
    for (uint64_t i = 0; i < f.arrays.at("locations").second; ++i) {
      uint32_t offset; memcpy(&offset, (void *)(locations + 8 * i), 4);
      if (clientImage + offset == p.slot) return locations + 8 * i;
    }
    return 0;
  }
  static size_t firstPlainOf(const Fixture &f, unsigned exporter) { size_t i = 0; while (f.plain[i].exporter != exporter) ++i; return i; }
  static Decoded decodeFlags(uint32_t f) {
    Decoded d; d.auth = f & 1; d.high7 = (f >> 1) & 0x7f; d.addend = d.auth ? (f >> 9) & 0x1f : (f >> 9) & 0x7f;
    d.addrDiv = d.auth && ((f >> 14) & 1); d.keyData = d.auth && ((f >> 15) & 1); d.disc = d.auth ? f >> 16 : 0;
    d.explained = d.auth ? d.high7 == 0 : (f >> 16) == 0; return d;
  }

  struct Rejections { unsigned trials = 0, rejected = 0; void add(bool ok) { ++trials; if (!ok) ++rejected; } };

  static void poke(uint64_t address, unsigned bytes, uint64_t value) {
    const uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
    assert(mprotect((void *)(address & ~(page - 1)), 2 * page, PROT_READ | PROT_WRITE) == 0);
    memcpy((void *)address, &value, bytes);
  }
  static int mainOverride(const std::string &dir) {
    const Fixture f = loadManifest(dir);
    const DyldSharedCache *cache = mapFixture(dir);
    CHECK(setKind(f, "_OBJC_CLASS_$_beta", 2) == 8);                          // kind 8 is understood (objcClass): _beta gets a kind that is not
    CHECK(permissions(f.gotMapAddr) == "r--p");                 // the mapper left the DATA_CONST mapping read-only
    // a second DATA_CONST mapping that no slot is written into: it must never be made writable
    const uint64_t otherData = 0x180000000ull + 0x10000;
    poke(otherData + 0x280 + 40, 8, 5);                          // the .02 header: its mapping's flags AUTH_DATA | CONST_DATA
    assert(mprotect((void *)otherData, 4 * 0x4000, PROT_READ) == 0);
    CHECK(permissions(otherData) == "r--p");
    const Snapshot before = snapshot(f);

    // --- exporter 1 (libexpa): _beta has an export kind that is not understood (2), everything else is provided ---
    __block unsigned calls = 0; __block std::vector<std::string> seenSymbols; __block std::vector<std::string> permsAtResolve, otherAtResolve;
    auto resolver = ^bool(const char *symbol, uint64_t *address) {
      ++calls; seenSymbols.push_back(symbol); permsAtResolve.push_back(permissions(f.gotMapAddr)); otherAtResolve.push_back(permissions(otherData));
      *address = stubAddress(symbol); return *address != 0;
    };
    DyldSharedCache::PatchOverrideStats stats;
    CHECK(cache->overridePatchGotSlots(1, resolver, allClients, nullptr, &stats) == nullptr);
    CHECK(stats.exports == 4 && stats.slots == 7 && stats.patched == 6 && stats.unexplained == 1 && stats.missingExports == 0 && stats.missingSlots == 0);
    CHECK(stats.patched + stats.unexplained + stats.missingSlots == stats.slots && !stats.alreadyApplied);
    // the plain locations of the two clients: _alpha x6, _gamma x2, _plain_only patched; _beta (kind 7) is not understood
    CHECK(stats.plainSlots == 11 && stats.plainPatched == 10 && stats.plainUnexplained == 1 && stats.plainMissing == 0);
    // one lookup per export for the GOT and the plain table together: _alpha and _gamma are not looked up again, only _plain_only is new; _beta is not even looked up
    CHECK(seenSymbols == (std::vector<std::string>{"_alpha", "_gamma", "_delta_data", "_plain_only"}));
    // writable only once the first write is about to happen: the first lookup still sees read-only, a later one sees writable
    CHECK(permsAtResolve[0] == "r--p" && permsAtResolve[2] == "rw-p");
    CHECK(permissions(f.gotMapAddr) == "r--p");                 // restored on return
    CHECK(otherAtResolve == (std::vector<std::string>{"r--p", "r--p", "r--p", "r--p"}) && permissions(otherData) == "r--p");

    // --- exporter 2 (libexpb): _charlie is not provided, _unexplained has an encoding nobody can explain ---
    DyldSharedCache::PatchOverrideStats stats2;
    permsAtResolve.clear();
    CHECK(cache->overridePatchGotSlots(2, resolver, allClients, nullptr, &stats2) == nullptr);
    CHECK(stats2.exports == 3 && stats2.slots == 3 && stats2.patched == 1 && stats2.unexplained == 1 && stats2.missingExports == 1 && stats2.missingSlots == 1);
    CHECK(stats2.patched + stats2.unexplained + stats2.missingSlots == stats2.slots);
    // _bravo x4 patched, _charlie x2 missing, _unexplained: one encoding that cannot be explained, one patched
    CHECK(stats2.plainSlots == 8 && stats2.plainPatched == 5 && stats2.plainUnexplained == 1 && stats2.plainMissing == 2);
    CHECK(stats2.plainPatched + stats2.plainUnexplained + stats2.plainMissing == stats2.plainSlots);
    CHECK(permissions(f.gotMapAddr) == "r--p");

    // --- an independent walk of the whole GOT mapping ---
    const Snapshot after = snapshot(f);
    std::map<uint64_t, const Got *> listed; for (const Got &g : f.got) listed[g.slot] = &g;
    std::map<uint64_t, const Plain *> plainListed; for (const Plain &p : f.plain) plainListed[p.slot] = &p;
    Rejections wrongModifier, wrongModifierPlain, wrongKeyPlain;
    unsigned patchedSeen = 0, untouchedSeen = 0, plainPatchedSeen = 0;
    for (uint64_t slot = f.gotMapAddr; slot < f.gotMapAddr + f.gotMapSize; slot += 8) {
      const uint64_t was = word(before, f, slot), now = word(after, f, slot);
      auto plainIt = plainListed.find(slot);
      if (plainIt != plainListed.end()) {
        // a client's own pointer: its symbol's stub plus ITS OWN addend, signed with ITS OWN key, discriminator and address diversity
        const Plain &p = *plainIt->second; const Decoded d = decodeFlags(p.flags);
        if (!d.explained || p.symbol == "_OBJC_CLASS_$_beta" || p.symbol == "_charlie") { CHECK(now == was); ++untouchedSeen; continue; }
        const uint64_t target = stubAddress(p.symbol) + d.addend; ++plainPatchedSeen;
        if (d.auth) {
          const uint64_t modifier = d.addrDiv ? ((slot & 0x0000ffffffffffffull) | ((uint64_t)d.disc << 48)) : d.disc;
          CHECK(authenticates(d.keyData, now, modifier, target));
          wrongModifierPlain.add(authenticates(d.keyData, now, modifier ^ 1, target));
          wrongKeyPlain.add(authenticates(!d.keyData, now, modifier, target));
        } else {
          CHECK(now == (target | ((uint64_t)d.high7 << 57)));
        }
        continue;
      }
      auto it = listed.find(slot);
      const bool shouldPatch = it != listed.end() && it->second->explained && it->second->symbol != "_OBJC_CLASS_$_beta" && it->second->symbol != "_charlie";
      if (!shouldPatch) { CHECK(now == was); ++untouchedSeen; continue; }
      const Got &g = *it->second; const uint64_t target = stubAddress(g.symbol) + g.addend; ++patchedSeen;
      if (g.auth) {
        const uint64_t modifier = g.addrDiv ? ((slot & 0x0000ffffffffffffull) | ((uint64_t)g.disc << 48)) : g.disc;
        CHECK(authenticates(g.keyData, now, modifier, target));
        wrongModifier.add(authenticates(g.keyData, now, modifier ^ 1, target));
        // (no check that now != target: a 7-bit PAC is zero once in 128 signatures; authenticates() above is the proof)
      } else {
        CHECK(now == (target | ((uint64_t)g.high7 << 57)));
      }
    }
    CHECK(patchedSeen == 7);
    // 9 + 5 patched. A wrong modifier or key is rejected, up to the chance that a short signature collides: the same tolerance as for the GOT
    printf("plain: rejected with a wrong modifier: %u of %u, with the other key: %u of %u\\n", wrongModifierPlain.rejected, wrongModifierPlain.trials, wrongKeyPlain.rejected, wrongKeyPlain.trials);
    CHECK(plainPatchedSeen == 15 && wrongModifierPlain.trials == 11 && wrongModifierPlain.rejected * 2 > wrongModifierPlain.trials && wrongKeyPlain.trials == 11 && wrongKeyPlain.rejected * 2 > wrongKeyPlain.trials);
    printf("rejected with a wrong modifier: %u of %u\\n", wrongModifier.rejected, wrongModifier.trials);
    CHECK(wrongModifier.trials >= 4 && wrongModifier.rejected * 2 > wrongModifier.trials);
    // the missing and the unexplained slots (GOT and plain) keep the cache's own pointer, and so do the control slots
    for (const Got &g : f.got) if (g.symbol == "_OBJC_CLASS_$_beta" || g.symbol == "_charlie" || !g.explained) CHECK(word(after, f, g.slot) == word(before, f, g.slot));
    for (uint64_t c : f.control) CHECK(word(after, f, c) == word(before, f, c));

    // --- idempotence: a second pass over a patched exporter does not even look the symbols up ---
    const unsigned callsBefore = calls;
    DyldSharedCache::PatchOverrideStats again;
    CHECK(cache->overridePatchGotSlots(1, resolver, nullptr, nullptr, &again) == nullptr);
    CHECK(again.alreadyApplied && again.patched == 0 && again.slots == 0 && calls == callsBefore);
    const Snapshot afterAgain = snapshot(f);
    CHECK(afterAgain.words == after.words);

    // --- the exporters with nothing in the GOT table are fine and write nothing ---
    for (unsigned image : {0u, 3u}) {
      DyldSharedCache::PatchOverrideStats none;
      CHECK(cache->overridePatchGotSlots(image, resolver, allClients, nullptr, &none) == nullptr && none.exports == 0 && none.patched == 0);
    }
    CHECK(snapshot(f).words == after.words && permissions(f.gotMapAddr) == "r--p");
    CHECK_ERR(cache->overridePatchGotSlots(77, resolver, allClients, nullptr, &stats), "image index");
    printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
    return failures != 0;
  }

  // Which clients get their plain locations: only the ones the caller names. A client that is not loaded is untouched (its pages are never copied),
  // one that is loaded later gets its slots through a second call for the exporter that is done, one that has run already keeps the cache's pointer.
  static bool plainPatchedAs(const Plain &p, uint64_t now) {
    const Decoded d = decodeFlags(p.flags); const uint64_t target = stubAddress(p.symbol) + d.addend;
    if (!d.auth) return now == (target | ((uint64_t)d.high7 << 57));
    return authenticates(d.keyData, now, d.addrDiv ? ((p.slot & 0x0000ffffffffffffull) | ((uint64_t)d.disc << 48)) : d.disc, target);
  }
  static int mainClients(const std::string &dir) {
    const Fixture f = loadManifest(dir);
    const DyldSharedCache *cache = mapFixture(dir);
    CHECK(setKind(f, "_OBJC_CLASS_$_beta", 2) == 8);                          // a kind that is not understood: the class is left out of the counts below
    const Snapshot before = snapshot(f);
    __block unsigned lookups = 0;
    auto resolver = ^bool(const char *symbol, uint64_t *address) { ++lookups; *address = stubAddress(symbol); return *address != 0; };
    auto patched = [&](const Snapshot &now, unsigned exporter, unsigned client, bool wantPatched, bool wantUnexplainedKept = true) {
      for (const Plain &p : f.plain) {
        if (p.exporter != exporter || p.client != client) continue;
        const bool refused = !decodeFlags(p.flags).explained || p.symbol == "_OBJC_CLASS_$_beta" || p.symbol == "_charlie";
        if (!wantPatched || refused) CHECK(word(now, f, p.slot) == word(before, f, p.slot));
        else CHECK(word(now, f, p.slot) != word(before, f, p.slot) && plainPatchedAs(p, word(now, f, p.slot)));
      }
    };
    // 1. launch: client 3 is loaded, client 2 is not
    DyldSharedCache::PatchOverrideStats s1;
    CHECK(cache->overridePatchGotSlots(1, resolver, ^int(uint32_t c) { return c == 3 ? DyldSharedCache::kPlainClientPatch : DyldSharedCache::kPlainClientIgnore; }, nullptr, &s1) == nullptr);
    CHECK(s1.slots == 7 && s1.patched == 6 && s1.plainSlots == 8 && s1.plainPatched == 7 && s1.plainUnexplained == 1 && s1.plainClientsRunning == 0);
    const Snapshot after1 = snapshot(f);
    patched(after1, 1, 3, true); patched(after1, 1, 2, false);
    // 2. a dlopen loads client 2; client 3 has run. The exporter is done: no GOT work, only client 2 gets patched, client 3 is not counted again
    DyldSharedCache::PatchOverrideStats s2;
    auto late = ^int(uint32_t c) { return c == 2 ? DyldSharedCache::kPlainClientPatch : c == 3 ? DyldSharedCache::kPlainClientRunning : DyldSharedCache::kPlainClientIgnore; };
    CHECK(cache->overridePatchGotSlots(1, resolver, late, nullptr, &s2) == nullptr);
    CHECK(s2.alreadyApplied && s2.exports == 0 && s2.slots == 0 && s2.patched == 0 && s2.plainSlots == 2 && s2.plainPatched == 2 && s2.plainClientsRunning == 0);
    const Snapshot after2 = snapshot(f);
    patched(after2, 1, 2, true);
    for (const Plain &p : f.plain) if (p.exporter == 1 && p.client == 3) CHECK(word(after2, f, p.slot) == word(after1, f, p.slot));
    for (const Got &g : f.got) if (g.exporter == 1) CHECK(word(after2, f, g.slot) == word(after1, f, g.slot));
    // an exporter's plain table is validated once, at its first entry: a bad location that appears afterwards is not looked at on a re-entry for another
    // client (no full validation of every exporter's locations per dlopen)
    {
      const Plain *of3 = nullptr; for (const Plain &p : f.plain) if (p.exporter == 1 && p.client == 3) { of3 = &p; break; }
      CHECK(of3 != nullptr);
      const uint64_t record = plainLocationRecord(f, *of3);
      CHECK(record != 0);
      uint32_t savedOffset; memcpy(&savedOffset, (void *)record, 4);
      poke(record, 4, 0x7fff0000u);
      DyldSharedCache::PatchOverrideStats s2b;
      CHECK(cache->overridePatchGotSlots(1, resolver, late, nullptr, &s2b) == nullptr && s2b.alreadyApplied);
      poke(record, 4, savedOffset);
    }
    // an exporter that is done, with no client to name: no lookup, no write
    const unsigned lookupsBefore = lookups;
    DyldSharedCache::PatchOverrideStats s3;
    CHECK(cache->overridePatchGotSlots(1, resolver, nullptr, nullptr, &s3) == nullptr && s3.alreadyApplied && s3.plainSlots == 0 && lookups == lookupsBefore);
    CHECK(snapshot(f).words == after2.words);
    // two clients named Patch with one that is not between them in the exporter's client order (3, 2, 1): the re-entry must not stop on the table tiling
    {
      DyldSharedCache::PatchOverrideStats s2c;
      const Snapshot beforeNonAdjacent = snapshot(f);
      auto nonAdjacent = ^int(uint32_t c) { return (c == 3 || c == 1) ? DyldSharedCache::kPlainClientPatch : DyldSharedCache::kPlainClientIgnore; };
      const char *error = cache->overridePatchGotSlots(1, resolver, nonAdjacent, nullptr, &s2c);
      CHECK(error == nullptr);
      if (error != nullptr) printf("FAIL non-adjacent Patch clients on re-entry: %s\\n", error);
      const Snapshot afterNonAdjacent = snapshot(f);
      patched(afterNonAdjacent, 1, 1, true);
      for (const Plain &p : f.plain) if (p.exporter == 1 && p.client == 2) CHECK(word(afterNonAdjacent, f, p.slot) == word(beforeNonAdjacent, f, p.slot));
    }
    // 3. a stand-in that appears after client 3 ran: its GOT is done, client 3 keeps the cache's pointers and is counted, client 2 (new) is patched
    DyldSharedCache::PatchOverrideStats s4;
    CHECK(cache->overridePatchGotSlots(2, resolver, late, nullptr, &s4) == nullptr);
    CHECK(!s4.alreadyApplied && s4.slots == 3 && s4.patched == 1 && s4.plainSlots == 2 && s4.plainPatched == 2 && s4.plainClientsRunning == 1);
    const Snapshot after4 = snapshot(f);
    patched(after4, 2, 3, false); patched(after4, 2, 2, true);
    printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
    return failures != 0;
  }

  // Refusals that stop the override before it writes: each must leave the GOT mapping read-only and untouched.
  static int mainErrors(const std::string &dir) {
    const Fixture f = loadManifest(dir);
    const DyldSharedCache *cache = mapFixture(dir);
    CHECK(setKind(f, "_OBJC_CLASS_$_beta", 2) == 8);
    const Snapshot before = snapshot(f);
    DyldSharedCache::PatchOverrideStats stats;
    auto good = ^bool(const char *symbol, uint64_t *address) { *address = stubAddress(symbol); return *address != 0; };
    // The plain table of the exporter is validated in the override path, whichever clients are named (a client that is not loaded may be
    // loaded next): a location outside the mappings that carry slide info stops it before anything is written, the GOT included.
    {
      const uint64_t record = plainLocationRecord(f, f.plain[firstPlainOf(f, 2)]);
      CHECK(record != 0);
      uint32_t savedOffset; memcpy(&savedOffset, (void *)record, 4);
      poke(record, 4, 0x7fff0000u);
      auto ignoreAll = ^int(uint32_t) { return DyldSharedCache::kPlainClientIgnore; };
      CHECK_ERR(cache->overridePatchGotSlots(2, good, allClients, nullptr, &stats), "location lies outside the mappings");
      CHECK_ERR(cache->overridePatchGotSlots(2, good, ignoreAll, nullptr, &stats), "location lies outside the mappings");
      CHECK_ERR(cache->overridePatchGotSlots(2, good, nullptr, nullptr, &stats), "location lies outside the mappings");
      CHECK(snapshot(f).words == before.words && permissions(f.gotMapAddr) == "r--p");
      poke(record, 4, savedOffset);
    }
    // an address that does not fit the 48-bit pointer field of an authenticated pointer, however high its first stray bit is
    for (uint64_t stray : {1ull << 48, 1ull << 50, 1ull << 55, 1ull << 60}) {
      CHECK_ERR(cache->overridePatchGotSlots(2, ^bool(const char *, uint64_t *address) { *address = stray; return true; }, allClients, nullptr, &stats), "does not fit");
    }
    CHECK(snapshot(f).words == before.words && permissions(f.gotMapAddr) == "r--p");
    // a GOT slot that is misaligned (the table check accepts it: it only needs the 8 bytes inside a mapping)
    const uint64_t gotLocations = f.arrays.at("gotLocations").first, bravo = gotLocations + 16 * 7;
    uint32_t savedLo; memcpy(&savedLo, (void *)bravo, 4);
    poke(bravo, 4, savedLo + 4);
    CHECK_ERR(cache->overridePatchGotSlots(2, good, allClients, nullptr, &stats), "misaligned");
    poke(bravo, 4, savedLo);
    CHECK(snapshot(f).words == before.words && permissions(f.gotMapAddr) == "r--p");
    // a slot in a mapping that is neither DATA_CONST nor writable: refused, not a fault
    const uint64_t flagsField = f.gotMapAddr - 0x10000 + 0x280 + 56 + 40;      // the .03 sub-cache header: mapping 1's flags
    uint64_t savedFlags; memcpy(&savedFlags, (void *)flagsField, 8);
    poke(flagsField, 8, 1);
    CHECK_ERR(cache->overridePatchGotSlots(2, good, allClients, nullptr, &stats), "cannot be made writable");
    poke(flagsField, 8, savedFlags);
    CHECK(snapshot(f).words == before.words && permissions(f.gotMapAddr) == "r--p");
    // a failure to make the mapping writable is an error, before anything is written
    gFailProtect = 1;
    CHECK_ERR(cache->overridePatchGotSlots(2, good, allClients, nullptr, &stats), "could not make a DATA_CONST mapping writable");
    gFailProtect = 0;
    CHECK(snapshot(f).words == before.words && permissions(f.gotMapAddr) == "r--p");
    // a plain location that is misaligned (the table check accepts it, as for the GOT) stops the override after the GOT part is done
    const Plain &firstOf2 = f.plain[firstPlainOf(f, 2)];                                     // the first plain location of exporter 2
    const uint64_t misaligned = plainLocationRecord(f, firstOf2);
    CHECK(misaligned != 0 && firstOf2.client == 3);
    uint32_t savedOffset; memcpy(&savedOffset, (void *)misaligned, 4);
    poke(misaligned, 4, savedOffset + 4);
    const uint64_t plainSlot = firstOf2.slot, plainWas = *slotPtr(plainSlot);
    CHECK_ERR(cache->overridePatchGotSlots(2, good, allClients, nullptr, &stats), "misaligned");
    CHECK(permissions(f.gotMapAddr) == "r--p");                                              // put back on the early exit
    CHECK(*slotPtr(plainSlot) == plainWas);
    poke(misaligned, 4, savedOffset);
    // a mapping that is writable already (DATA_CONST by flag, but writable by protection) must stay writable
    const uint64_t protField = flagsField + 12;                                  // initProt follows flags (8), maxProt (4)
    uint32_t savedProt; memcpy(&savedProt, (void *)protField, 4);
    poke(protField, 4, 3);
    assert(mprotect((void *)f.gotMapAddr, f.gotMapSize, PROT_READ | PROT_WRITE) == 0);
    CHECK(cache->overridePatchGotSlots(2, good, allClients, nullptr, &stats) == nullptr && stats.patched == 1);
    CHECK(permissions(f.gotMapAddr) == "rw-p");
    poke(protField, 4, savedProt);
    assert(mprotect((void *)f.gotMapAddr, f.gotMapSize, PROT_READ) == 0);
    // a failure to put the mapping back is an error too (the exporter is not marked done)
    gFailProtect = 2;
    CHECK_ERR(cache->overridePatchGotSlots(1, good, allClients, nullptr, &stats), "could not make a DATA_CONST mapping read-only again");
    gFailProtect = 0;
    // a process that keeps DATA_CONST writable (gEnableSharedCacheDataConst false) is not toggled either way
    assert(mprotect((void *)f.gotMapAddr, f.gotMapSize, PROT_READ | PROT_WRITE) == 0);
    gEnableSharedCacheDataConst = false;
    CHECK(cache->overridePatchGotSlots(1, good, allClients, nullptr, &stats) == nullptr && stats.patched == 6 && stats.unexplained == 1);
    CHECK(permissions(f.gotMapAddr) == "rw-p");
    printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
    return failures != 0;
  }
  // Export kind 1 (cfObj2 in dyld's PatchKind: CoreFoundation's constant objects) is overridden like kind 0. The fixture's _beta (kind 8)
  // is turned into kind 1, so its authenticated data-key GOT slot must now be
  // written with the stub's address, and nothing may be logged as not understood.
  static unsigned gLogged;
  static void captureLog(const char *, ...) { ++gLogged; }
  static int mainKind1(const std::string &dir) {
    const Fixture f = loadManifest(dir);
    const DyldSharedCache *cache = mapFixture(dir);
    CHECK(setKind(f, "_OBJC_CLASS_$_beta", 1) == 8);
    const Snapshot before = snapshot(f);
    __block std::vector<std::string> seenSymbols;
    auto resolver = ^bool(const char *symbol, uint64_t *address) { seenSymbols.push_back(symbol); *address = stubAddress(symbol); return *address != 0; };
    DyldSharedCache::PatchOverrideStats stats;
    CHECK(cache->overridePatchGotSlots(1, resolver, allClients, captureLog, &stats) == nullptr);
    CHECK(stats.exports == 4 && stats.slots == 7 && stats.patched == 7 && stats.unexplained == 0 && gLogged == 0);
    CHECK(seenSymbols == (std::vector<std::string>{"_alpha", "_OBJC_CLASS_$_beta", "_gamma", "_delta_data", "_plain_only"}));
    CHECK(stats.plainSlots == 11 && stats.plainPatched == 11 && stats.plainUnexplained == 0 && stats.plainMissing == 0);
    const Snapshot after = snapshot(f);
    unsigned betaSlots = 0;
    for (const Got &g : f.got) {
      if ( g.symbol != "_OBJC_CLASS_$_beta" ) continue;
      ++betaSlots;
      CHECK(g.auth && g.keyData && !g.addrDiv && authenticates(1, word(after, f, g.slot), g.disc, stubAddress("_OBJC_CLASS_$_beta") + g.addend));
    }
    CHECK(betaSlots == 1);
    for (const Plain &p : f.plain) {
      if ( p.symbol != "_OBJC_CLASS_$_beta" ) continue;
      const Decoded d = decodeFlags(p.flags);
      CHECK(d.auth && d.keyData && !d.addrDiv && authenticates(1, word(after, f, p.slot), d.disc, stubAddress("_OBJC_CLASS_$_beta") + d.addend));
    }
    // everything else is untouched: the other exporter's slots and client (plain table) slots, and the control words
    for (const Got &g : f.got) if (g.exporter != 1) CHECK(word(after, f, g.slot) == word(before, f, g.slot));
    for (const Plain &p : f.plain) if (p.exporter != 1) CHECK(word(after, f, p.slot) == word(before, f, p.slot));
    for (uint64_t c : f.control) CHECK(word(after, f, c) == word(before, f, c));
    printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
    return failures != 0;
  }
  // Export kind 8 (objcClass): the fixture's _beta is one as generated. A class the stand-in defines gets its address like a regular export;
  // one it lacks (nilClass) gets nil in every slot, unsigned, with one log line naming the class; a missing regular export still keeps
  // the cache's pointer, and a kind that is not understood still is logged and left.
  static std::vector<std::string> gLines;
  static void captureLines(const char *format, ...) { char b[512]; va_list a; va_start(a, format); vsnprintf(b, sizeof b, format, a); va_end(a); gLines.push_back(b); }
  static int mainKind8(const std::string &dir, bool nilClass, bool quiet = false) {
    const Fixture f = loadManifest(dir);
    const DyldSharedCache *cache = mapFixture(dir);
    CHECK(setKind(f, "_OBJC_CLASS_$_beta", 8) == 8);
    const Snapshot before = snapshot(f);
    auto resolver = ^bool(const char *symbol, uint64_t *address) {
      if (nilClass && std::string(symbol) == "_OBJC_CLASS_$_beta") return false;
      *address = stubAddress(symbol); return *address != 0; };
    DyldSharedCache::PatchOverrideStats stats;
    CHECK(cache->overridePatchGotSlots(1, resolver, allClients, quiet ? nullptr : captureLines, &stats) == nullptr);
    CHECK(stats.nilClasses == (nilClass ? 1u : 0u));
    CHECK(stats.exports == 4 && stats.slots == 7 && stats.patched == 7 && stats.unexplained == 0 && stats.missingExports == 0 && stats.missingSlots == 0);
    // the class's plain location follows its GOT slot (one lookup per export, so one nil count and one line)
    CHECK(stats.plainSlots == 11 && stats.plainPatched == 11 && stats.plainUnexplained == 0 && stats.plainMissing == 0);
    const Snapshot after = snapshot(f);
    unsigned betaSlots = 0, betaPlain = 0;
    for (const Got &g : f.got) {
      if ( g.symbol != "_OBJC_CLASS_$_beta" ) continue;
      ++betaSlots;
      if (nilClass) CHECK(word(after, f, g.slot) == 0);
      else CHECK(g.auth && g.keyData && !g.addrDiv && authenticates(1, word(after, f, g.slot), g.disc, stubAddress("_OBJC_CLASS_$_beta") + g.addend));
    }
    CHECK(betaSlots == 1);
    for (const Plain &p : f.plain) {
      if ( p.symbol != "_OBJC_CLASS_$_beta" ) continue;
      ++betaPlain;
      const Decoded d = decodeFlags(p.flags);
      if (nilClass) CHECK(word(after, f, p.slot) == 0);
      else CHECK(d.auth && d.keyData && !d.addrDiv && authenticates(1, word(after, f, p.slot), d.disc, stubAddress("_OBJC_CLASS_$_beta") + d.addend));
    }
    CHECK(betaPlain == 1);
    if (quiet) CHECK(gLines.empty());   // without a logger (dyld without the verbose mapping option) the per-class line is not produced
    else if (nilClass) CHECK(gLines.size() == 1 && gLines[0].find("_OBJC_CLASS_$_beta") != std::string::npos && gLines[0].find("nil") != std::string::npos);
    else CHECK(gLines.empty());
    for (const Got &g : f.got) if (g.exporter != 1) CHECK(word(after, f, g.slot) == word(before, f, g.slot));
    for (const Plain &p : f.plain) if (p.exporter != 1) CHECK(word(after, f, p.slot) == word(before, f, p.slot));
    for (uint64_t c : f.control) CHECK(word(after, f, c) == word(before, f, c));
    // a missing export of a regular kind still keeps the cache's pointer, with no line about it
    DyldSharedCache::PatchOverrideStats stats2;
    gLines.clear();
    CHECK(cache->overridePatchGotSlots(2, resolver, allClients, captureLines, &stats2) == nullptr);
    CHECK(stats2.missingExports == 1 && stats2.missingSlots == 1);
    for (const std::string &l : gLines) CHECK(l.find("_charlie") == std::string::npos);
    printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
    return failures != 0;
  }
  // A kind 8 export that is not an objc class or metaclass (Swift metadata, a block isa, an xpc type) that the process lacks keeps the cache's pointer.
  static int mainKind8Other(const std::string &dir) {
    const Fixture f = loadManifest(dir);
    const DyldSharedCache *cache = mapFixture(dir);
    CHECK(setKind(f, "_gamma", 8) == 0);
    CHECK(setKind(f, "_plain_only", 8) == 0);                    // an export that only the plain table lists: the same rule, through the same lookup
    const Snapshot before = snapshot(f);
    auto resolver = ^bool(const char *symbol, uint64_t *address) {
      if (std::string(symbol) == "_gamma" || std::string(symbol) == "_plain_only") return false;
      *address = stubAddress(symbol); return *address != 0; };
    DyldSharedCache::PatchOverrideStats stats;
    CHECK(cache->overridePatchGotSlots(1, resolver, allClients, nullptr, &stats) == nullptr);
    CHECK(stats.nilClasses == 0 && stats.missingExports == 1 && stats.missingSlots >= 1);
    CHECK(stats.plainMissing == 3 && stats.plainPatched == 8 && stats.plainUnexplained == 0);   // _gamma x2 and _plain_only x1 keep the cache's pointer
    const Snapshot after = snapshot(f);
    for (const Got &g : f.got) if (g.symbol == "_gamma") CHECK(word(after, f, g.slot) == word(before, f, g.slot));
    for (const Plain &p : f.plain) if (p.symbol == "_gamma" || p.symbol == "_plain_only") CHECK(word(after, f, p.slot) == word(before, f, p.slot));
    printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
    return failures != 0;
  }
  // A cache without patch info: the override is refused and not one word of any mapping changes.
  static int mainNoPatchInfo(const std::string &dir) {
    const DyldSharedCache *cache = mapFixture(dir);
    const uint64_t data = 0x180000000ull + 0x10000, size = 4 * 0x4000;
    std::vector<uint64_t> before((uint64_t *)data, (uint64_t *)(data + size));
    DyldSharedCache::PatchOverrideStats stats;
    CHECK(!cache->hasPatchInfoV4());
    CHECK_ERR(cache->overridePatchGotSlots(0, ^bool(const char *, uint64_t *) { CHECK(false); return false; }, allClients, nullptr, &stats), "outside the cache mappings");
    CHECK(std::vector<uint64_t>((uint64_t *)data, (uint64_t *)(data + size)) == before && stats.patched == 0);
    printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
    return failures != 0;
  }
  int main(int argc, char **argv) {
    assert(argc >= 3);
    const std::string mode = argv[2];
    if ( mode == "clients" ) return mainClients(argv[1]);
    return mode == "errors" ? mainErrors(argv[1]) : mode == "nopatch" ? mainNoPatchInfo(argv[1]) : mode == "kind1" ? mainKind1(argv[1]) : mode == "kind8" ? mainKind8(argv[1], false) : mode == "kind8nil" ? mainKind8(argv[1], true) : mode == "kind8other" ? mainKind8Other(argv[1]) : mode == "kind8quiet" ? mainKind8(argv[1], true, true) : mainOverride(argv[1]);
  }
CPP

Dir.mktmpdir('patch-info-v4-override-') do |dir|
  File.write("#{dir}/test.cpp", "#{SplitCacheHarness.prefix(root)}\n#{PatchFixtureProgram::PREFIX}\n#{OVERRIDE_MAIN}")
  failed_build = SplitCacheHarness.compile(root, dir)
  abort failed_build if failed_build
  out, st = Open3.capture2e('python3', '-I', "#{root}/tests/gen-split-cache-fixture.py", "#{dir}/fx", '--variant', 'patch', '--base', base)
  abort out unless st.success?
  # patch_high puts the GOT 4 GiB above the cache base, so the high word of every GOT offset is used
  out, st = Open3.capture2e('python3', '-I', "#{root}/tests/gen-split-cache-fixture.py", "#{dir}/fxh", '--variant', 'patch_high', '--base', base)
  abort out unless st.success?
  [%w[fx override], %w[fx errors], %w[fxh override], %w[fx clients], %w[fx kind1], %w[fx kind8], %w[fx kind8nil], %w[fx kind8quiet], %w[fx kind8other]].each do |fixture, mode|
    out, st = Open3.capture2e("#{dir}/test", "#{dir}/#{fixture}", mode)
    puts out
    abort "patch info v4 override test (#{fixture} #{mode}) failed" unless st.success? && out.include?('RESULT ok')
  end
  out, st = Open3.capture2e('python3', '-I', "#{root}/tests/gen-split-cache-fixture.py", "#{dir}/fx0", '--base', base)
  abort out unless st.success?
  out, st = Open3.capture2e("#{dir}/test", "#{dir}/fx0", 'nopatch')
  puts out
  abort 'patch info v4 override test (no patch info) failed' unless st.success? && out.include?('RESULT ok')
  puts 'PASS patch info v4 override: signed slots authenticate, missing and unexplained slots keep the cache pointer, idempotent, DATA_CONST writable only around the writes'
end
