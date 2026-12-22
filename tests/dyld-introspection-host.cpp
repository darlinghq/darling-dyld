// Driver of tests/dyld-introspection.rb: it is appended to the definitions cut out of src/dyldAPIsInLibSystem.cpp (which declare
// the dyld_* functions, and, for the native build, std::function blocks) and runs them over synthetic 64-bit Mach-O images in memory.
// The Mach-O types and the four image-list functions it fakes come from the prelude of that script.
static int failures = 0;
#define EXPECT(cond) do { if ( (cond) ) printf("PASS %s\n", #cond); else { printf("FAIL line %d: %s\n", __LINE__, #cond); ++failures; } } while (0)

// ---- synthetic 64-bit Mach-O images: header, then load commands, all in memory ----
struct ImageBuf { alignas(16) unsigned char bytes[1024]; uint32_t used; };
static mach_header_64* hdr(ImageBuf& im) { return (mach_header_64*)im.bytes; }
static void begin(ImageBuf& im, uint32_t magic)
{
  memset(&im, 0, sizeof(im));
  hdr(im)->magic = magic;
  im.used = sizeof(mach_header_64);
}
static void add(ImageBuf& im, const void* cmd, uint32_t size)
{
  memcpy(im.bytes + im.used, cmd, size);
  im.used += size;
  hdr(im)->ncmds += 1;
  hdr(im)->sizeofcmds += size;
}
static void addFiller(ImageBuf& im) { load_command c = { 0x2 /* LC_SYMTAB */, 24 }; unsigned char b[24] = {}; memcpy(b, &c, sizeof(c)); add(im, b, 24); }
static void addUUID(ImageBuf& im, unsigned char first)
{
  uuid_command c = {};
  c.cmd = LC_UUID; c.cmdsize = sizeof(c);
  for (int i = 0; i != 16; ++i) c.uuid[i] = first + i;
  add(im, &c, sizeof(c));
}
// the name sits at nameOffset after the command, not necessarily right behind it (24 bytes)
static void addInstallName(ImageBuf& im, const char* name, uint32_t nameOffset)
{
  unsigned char b[128] = {};
  dylib_command* c = (dylib_command*)b;
  c->cmd = LC_ID_DYLIB;
  c->dylib.name.offset = nameOffset;
  memcpy(b + nameOffset, name, strlen(name) + 1);
  c->cmdsize = (nameOffset + strlen(name) + 1 + 7) & ~7u;
  add(im, b, c->cmdsize);
}
// segname is copied with no terminator when it has 16 characters, as in a real file
static void addSegment(ImageBuf& im, const char* name, uint64_t vmaddr, uint64_t vmsize, uint64_t filesize, int maxprot, int initprot)
{
  segment_command_64 c = {};
  c.cmd = LC_SEGMENT_64; c.cmdsize = sizeof(c);
  memcpy(c.segname, name, strlen(name) < 16 ? strlen(name) : 16);
  c.vmaddr = vmaddr; c.vmsize = vmsize; c.filesize = filesize; c.maxprot = maxprot; c.initprot = initprot;
  add(im, &c, sizeof(c));
}

static ImageBuf gA, gB, gC, gD, gW32;
static const char* kSixteen = "__SIXTEEN_CHARS_";   // exactly 16 characters: no NUL in the file
struct Slot { const mach_header* mh; const char* name; intptr_t slide; };
static Slot gList[8];
static uint32_t gCount = 0;
// when armed, the slide lookup of this index first removes the head of the list, as a concurrent dlclose would
static int gCloseAtSlideLookup = -1;
extern "C" {
  mach_port_t mach_task_self(void) { return 0x103; }
  boolean_t mach_task_is_self(mach_port_t t) { return t == 0x103 || t == 0x104; }   // 0x104: a read port of the same task
  uint32_t _dyld_image_count(void) { return gCount; }
  const struct mach_header* _dyld_get_image_header(uint32_t i) { return i < gCount ? gList[i].mh : NULL; }
  const char* _dyld_get_image_name(uint32_t i) { return i < gCount ? gList[i].name : NULL; }
  intptr_t _dyld_get_image_vmaddr_slide(uint32_t i)
  {
    if ( (int)i == gCloseAtSlideLookup ) {
      gCloseAtSlideLookup = -1;
      for (uint32_t k = 1; k < gCount; ++k) gList[k - 1] = gList[k];
      --gCount;
    }
    return i < gCount ? gList[i].slide : 0;
  }
}

struct Seg { char name[64]; uint64_t addr, size; int perm; };
static unsigned char kUUID[16], kUUID2[16];

// collects the segments of one image
static int segmentsOf(dyld_image_t im, Seg* out, int max, bool* any)
{
  int ns = 0;
  *any = dyld_image_for_each_segment_info(im, [&](const char* name, uint64_t addr, uint64_t size, int perm) {
    if ( ns < max ) { snprintf(out[ns].name, sizeof(out[ns].name), "%.40s", name); out[ns].addr = addr; out[ns].size = size; out[ns].perm = perm; }
    ++ns;
  });
  return ns;
}
static int contentReads(dyld_image_t im, const char* name, const void** content, uint64_t* addr, uint64_t* size, bool* found)
{
  int reads = 0;
  *found = dyld_image_content_for_segment(im, name, [&](const void* c, uint64_t a, uint64_t s) { ++reads; *content = c; *addr = a; *size = s; });
  return reads;
}

int main()
{
  for (int i = 0; i != 16; ++i) { kUUID[i] = 0x10 + i; kUUID2[i] = 0x80 + i; }
  // A: filler, two uuids and two install names (the first of each counts; the first name is at offset 32, not 24),
  //    __PAGEZERO (not readable, no file content), a 16-character segment whose file size is smaller than its vm size,
  //    a readable zero-fill segment (no file content); slid by 0x10000
  begin(gA, MH_MAGIC_64);
  addFiller(gA); addUUID(gA, 0x10); addInstallName(gA, "@rpath/libA.dylib", 32); addUUID(gA, 0x80); addInstallName(gA, "@rpath/other.dylib", 24);
  addSegment(gA, "__PAGEZERO", 0, 0x4000, 0, 0, 0);
  addSegment(gA, kSixteen, 0x4001, 0x2000, 0x1000, 7, 5);
  addSegment(gA, "__ZEROFILL", 0x8000, 0x3000, 0, 7, 3);
  // B: no uuid, no install name, one segment; slid by 0x20000
  begin(gB, MH_MAGIC_64); addFiller(gB); addSegment(gB, "__DATA", 0x8000, 0x1000, 0x1000, 7, 3);
  // C: uuid and one segment; slid by 0x2000
  begin(gC, MH_MAGIC_64); addUUID(gC, 0x10); addSegment(gC, "__TEXT", 0x1000, 0x500, 0x500, 5, 5);
  // D: nothing of interest but an unrelated command; slid by 0x30000
  begin(gD, MH_MAGIC_64); addFiller(gD);
  // a 32-bit image (a 28-byte header would be read wrongly as 64-bit)
  begin(gW32, MH_MAGIC);
  gList[0] = { (const mach_header*)&gA, "/usr/lib/libA.dylib", 0x10000 };
  gList[1] = { (const mach_header*)&gW32, "/usr/lib/lib32.dylib", 0 };
  gList[2] = { (const mach_header*)&gB, "/bin/exeB", 0x20000 };
  gList[3] = { NULL, "/gone", 0 };
  gList[4] = { (const mach_header*)&gC, "/usr/lib/libC.dylib", 0x2000 };
  gList[5] = { (const mach_header*)&gD, "/usr/lib/libD.dylib", 0x30000 };
  gCount = 6;

  // processes: the current task by either name, never another one
  dyld_process_t cur = dyld_process_create_for_current_task();
  EXPECT(cur != NULL);
  kern_return_t kr = -1;
  dyld_process_t same = dyld_process_create_for_task(mach_task_self(), &kr);
  EXPECT(same != NULL && kr == KERN_SUCCESS);
  kr = -1;
  dyld_process_t readPort = dyld_process_create_for_task(0x104, &kr);
  EXPECT(readPort != NULL && kr == KERN_SUCCESS);
  kr = -1;
  EXPECT(dyld_process_create_for_task(0x777, &kr) == NULL);
  EXPECT(kr == KERN_FAILURE);
  EXPECT(dyld_process_create_for_task(0x777, NULL) == NULL);
  kr = -1;
  EXPECT(dyld_process_create_for_task(0, &kr) == NULL && kr == KERN_FAILURE);   // MACH_PORT_NULL: macOS answers KERN_FAILURE
  dyld_process_t same2 = dyld_process_create_for_task(mach_task_self(), NULL);
  EXPECT(same2 != NULL);
  kr = -1;
  EXPECT(dyld_process_snapshot_create_for_process(NULL, &kr) == NULL);
  EXPECT(kr == KERN_INVALID_ARGUMENT);
  EXPECT(dyld_process_snapshot_create_for_process(NULL, NULL) == NULL);
  dyld_process_dispose(NULL);
  dyld_process_snapshot_dispose(NULL);
  dyld_process_snapshot_for_each_image(NULL, [&](dyld_image_t) { EXPECT(!"the block is called for a NULL snapshot"); });

  // the snapshot lists the four 64-bit images in order and is a copy: the list changing afterwards does not matter
  kr = -1;
  dyld_process_snapshot_t snap = dyld_process_snapshot_create_for_process(cur, &kr);
  EXPECT(snap != NULL && kr == KERN_SUCCESS);
  dyld_process_snapshot_t snapNoKr = dyld_process_snapshot_create_for_process(cur, NULL);
  EXPECT(snapNoKr != NULL);
  dyld_process_snapshot_dispose(snapNoKr);
  uint32_t savedCount = gCount;
  gCount = 0;
  dyld_image_t imgs[8];
  int n = 0;
  dyld_process_snapshot_for_each_image(snap, [&](dyld_image_t im) { if ( n < 8 ) imgs[n] = im; ++n; });
  gCount = savedCount;
  EXPECT(n == 4);
  if ( n != 4 ) { printf("FAIL cannot continue with %d images\n", n); return 1; }
  EXPECT(strcmp(dyld_image_get_file_path(imgs[0]), "/usr/lib/libA.dylib") == 0);
  EXPECT(strcmp(dyld_image_get_file_path(imgs[1]), "/bin/exeB") == 0);
  EXPECT(strcmp(dyld_image_get_file_path(imgs[2]), "/usr/lib/libC.dylib") == 0);
  EXPECT(strcmp(dyld_image_get_file_path(imgs[3]), "/usr/lib/libD.dylib") == 0);
  EXPECT(dyld_image_get_file_path(NULL) == NULL);

  // uuid: the first LC_UUID, copied for A and C; false (and the output untouched) for B and D
  uuid_t u;
  unsigned char untouched[16]; memset(untouched, 0xee, 16);
  memset(u, 0xee, sizeof(u));
  EXPECT(dyld_image_copy_uuid(imgs[0], &u) && memcmp(u, kUUID, 16) == 0 && memcmp(u, kUUID2, 16) != 0);
  memset(u, 0xee, sizeof(u));
  EXPECT(dyld_image_copy_uuid(imgs[2], &u) && memcmp(u, kUUID, 16) == 0);
  memset(u, 0xee, sizeof(u));
  EXPECT(!dyld_image_copy_uuid(imgs[1], &u));
  EXPECT(!dyld_image_copy_uuid(imgs[3], &u));
  EXPECT(memcmp(u, untouched, 16) == 0);
  EXPECT(!dyld_image_copy_uuid(NULL, &u));

  // install name: the first LC_ID_DYLIB, read at its own name offset (it differs from the path); NULL when absent
  EXPECT(dyld_image_get_installname(imgs[0]) != NULL && strcmp(dyld_image_get_installname(imgs[0]), "@rpath/libA.dylib") == 0);
  EXPECT(dyld_image_get_installname(imgs[1]) == NULL);
  EXPECT(dyld_image_get_installname(imgs[2]) == NULL);
  EXPECT(dyld_image_get_installname(NULL) == NULL);

  // segment info, per image with its own slide: names (the 16-character one has no NUL in the file), slid addresses, sizes, initprot
  Seg segs[8]; bool any = false;
  EXPECT(segmentsOf(imgs[0], segs, 8, &any) == 3 && any);
  EXPECT(strcmp(segs[0].name, "__PAGEZERO") == 0 && segs[0].addr == 0x10000 && segs[0].size == 0x4000 && segs[0].perm == 0);
  EXPECT(strcmp(segs[1].name, kSixteen) == 0);
  EXPECT(segs[1].addr == 0x14001);
  EXPECT(segs[1].size == 0x2000);
  EXPECT(segs[1].perm == 5);
  EXPECT(strcmp(segs[2].name, "__ZEROFILL") == 0 && segs[2].addr == 0x18000 && segs[2].size == 0x3000 && segs[2].perm == 3);
  EXPECT(segmentsOf(imgs[1], segs, 8, &any) == 1 && any);
  EXPECT(strcmp(segs[0].name, "__DATA") == 0 && segs[0].addr == 0x28000 && segs[0].size == 0x1000 && segs[0].perm == 3);
  EXPECT(segmentsOf(imgs[2], segs, 8, &any) == 1 && any);
  EXPECT(strcmp(segs[0].name, "__TEXT") == 0 && segs[0].addr == 0x3000 && segs[0].size == 0x500 && segs[0].perm == 5);
  EXPECT(segmentsOf(imgs[3], segs, 8, &any) == 0 && !any);
  EXPECT(!dyld_image_for_each_segment_info(NULL, [&](const char*, uint64_t, uint64_t, int) { EXPECT(!"the block is called for a NULL image"); }));

  // segment content: the slid address and the vm size of the named readable segment (not the file size);
  // nothing for a missing name, a prefix of a name, a name that merely starts with a real one, or a segment that is not readable
  const void* content = NULL; uint64_t raddr = 0, rsize = 0; bool found = false;
  EXPECT(contentReads(imgs[0], kSixteen, &content, &raddr, &rsize, &found) == 1 && found);
  EXPECT(content == (const void*)(uintptr_t)0x14001 && raddr == 0x14001 && rsize == 0x2000);
  EXPECT(contentReads(imgs[0], "__ZEROFILL", &content, &raddr, &rsize, &found) == 1 && found);
  EXPECT(content == (const void*)(uintptr_t)0x18000 && raddr == 0x18000 && rsize == 0x3000);
  EXPECT(contentReads(imgs[1], "__DATA", &content, &raddr, &rsize, &found) == 1 && found && raddr == 0x28000 && rsize == 0x1000);
  EXPECT(contentReads(imgs[0], "__NOSUCH", &content, &raddr, &rsize, &found) == 0 && !found);
  EXPECT(contentReads(imgs[0], "__SIXTEEN", &content, &raddr, &rsize, &found) == 0 && !found);
  EXPECT(contentReads(imgs[0], "__SIXTEEN_CHARS_X", &content, &raddr, &rsize, &found) == 0 && !found);
  EXPECT(contentReads(imgs[0], "__SIXTEEN_CHARS_ AND A LONG TAIL", &content, &raddr, &rsize, &found) == 0 && !found);
  EXPECT(contentReads(imgs[0], "__PAGEZERO", &content, &raddr, &rsize, &found) == 0 && !found);
  EXPECT(contentReads(imgs[0], NULL, &content, &raddr, &rsize, &found) == 0 && !found);
  EXPECT(contentReads(imgs[1], kSixteen, &content, &raddr, &rsize, &found) == 0 && !found);
  EXPECT(contentReads(imgs[3], "__DATA", &content, &raddr, &rsize, &found) == 0 && !found);
  EXPECT(contentReads(NULL, kSixteen, &content, &raddr, &rsize, &found) == 0 && !found);

  // shared caches: none is ever reported
  EXPECT(dyld_process_snapshot_get_shared_cache(snap) == NULL);
  int cacheCalls = 0;
  dyld_for_each_installed_shared_cache([&](dyld_shared_cache_t) { ++cacheCalls; });
  dyld_shared_cache_for_each_file(NULL, [&](const char*) { ++cacheCalls; });
  dyld_shared_cache_for_each_image(NULL, [&](dyld_image_t) { ++cacheCalls; });
  EXPECT(cacheCalls == 0);
  EXPECT(dyld_shared_cache_get_base_address(NULL) == 0);
  EXPECT(dyld_shared_cache_get_mapped_size(NULL) == 0);
  EXPECT(!dyld_shared_cache_is_mapped_private(NULL));
  memset(u, 0xee, sizeof(u));
  dyld_shared_cache_copy_uuid(NULL, &u);
  unsigned char zero[16] = {};
  EXPECT(memcmp(u, zero, 16) == 0);
  dyld_process_snapshot_dispose(snap);

  // a list with no skipped entry: every image, in order, each with its own path and slide
  gList[0] = { (const mach_header*)&gA, "/usr/lib/libA.dylib", 0x10000 };
  gList[1] = { (const mach_header*)&gB, "/bin/exeB", 0x20000 };
  gList[2] = { (const mach_header*)&gC, "/usr/lib/libC.dylib", 0x2000 };
  gCount = 3;
  dyld_process_snapshot_t all = dyld_process_snapshot_create_for_process(cur, &kr);
  n = 0;
  dyld_process_snapshot_for_each_image(all, [&](dyld_image_t im) { if ( n < 8 ) imgs[n] = im; ++n; });
  EXPECT(n == 3);
  if ( n == 3 ) {
    EXPECT(strcmp(dyld_image_get_file_path(imgs[2]), "/usr/lib/libC.dylib") == 0);
    EXPECT(segmentsOf(imgs[2], segs, 8, &any) == 1 && segs[0].addr == 0x3000);
  }
  dyld_process_snapshot_dispose(all);

  // an empty list gives an empty snapshot, not a failure
  gCount = 0;
  kr = -1;
  dyld_process_snapshot_t empty = dyld_process_snapshot_create_for_process(cur, &kr);
  EXPECT(empty != NULL && kr == KERN_SUCCESS);
  n = 0;
  dyld_process_snapshot_for_each_image(empty, [&](dyld_image_t) { ++n; });
  EXPECT(n == 0);
  dyld_process_snapshot_dispose(empty);

  // an image closed while the snapshot is read (the list shifts between two lookups of one index): the entry is dropped,
  // never kept with the path or slide of its neighbour
  gList[0] = { (const mach_header*)&gA, "/usr/lib/libA.dylib", 0x10000 };
  gList[1] = { (const mach_header*)&gB, "/bin/exeB", 0x20000 };
  gList[2] = { (const mach_header*)&gC, "/usr/lib/libC.dylib", 0x2000 };
  gCount = 3;
  gCloseAtSlideLookup = 1;
  dyld_process_snapshot_t shifted = dyld_process_snapshot_create_for_process(cur, &kr);
  n = 0;
  dyld_process_snapshot_for_each_image(shifted, [&](dyld_image_t im) { if ( n < 8 ) imgs[n] = im; ++n; });
  EXPECT(n == 1);
  if ( n == 1 )
    EXPECT(strcmp(dyld_image_get_file_path(imgs[0]), "/usr/lib/libA.dylib") == 0);
  dyld_process_snapshot_dispose(shifted);

  dyld_process_dispose(cur); dyld_process_dispose(same); dyld_process_dispose(same2); dyld_process_dispose(readPort);
  if ( failures == 0 )
    printf("ok\n");
  return failures != 0;
}
