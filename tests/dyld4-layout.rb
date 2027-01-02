# The layout of a linked dyld4 dyld that the kernel side depends on: an MH_DYLINKER of the CPU that its entry
# state is for, segments that do not overlap, __TEXT executable and __DATA writable, LC_UUID, no imports, no
# initializers, __dyld_start as the entry point, __all_image_info first in __DATA (mldr looks for it there),
# every chained rebase inside the image and every symbol pointer on a chain. Each check must also fail on a
# copy of the input broken for it.
# Usage: ruby tests/dyld4-layout.rb <thin 64-bit dyld>

LC_SYMTAB = 0x2
LC_UNIXTHREAD = 0x5
LC_LOAD_DYLIB = 0xc
LC_SEGMENT_64 = 0x19
LC_ROUTINES_64 = 0x1a
LC_UUID = 0x1b
LC_DYLD_CHAINED_FIXUPS = 0x80000034
MH_EXECUTE = 0x2
MH_DYLINKER = 0x7
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000c
VM_PROT_WRITE = 0x2
VM_PROT_EXECUTE = 0x4
# S_NON_LAZY_SYMBOL_POINTERS, S_LAZY_SYMBOL_POINTERS. Other sections that hold pointers cannot be told from data.
SYMBOL_POINTER_SECTION_TYPES = [0x6, 0x7].freeze
INITIALIZER_SECTION_TYPES = [0x9, 0x16].freeze # S_MOD_INIT_FUNC_POINTERS, S_INIT_FUNC_OFFSETS
PC_REGISTER = { 4 => 16, 6 => 32 }.freeze      # x86_64 rip, arm64 pc in the thread state
THREAD_FLAVOR = { CPU_TYPE_X86_64 => 4, CPU_TYPE_ARM64 => 6 }.freeze

Segment = Struct.new(:name, :vmaddr, :vmsize, :fileoff, :initprot, :sections, :header)
Section = Struct.new(:name, :addr, :size, :offset, :flags, :header)

class Image
  attr_reader :data, :commands, :segments

  def initialize(data)
    @data = data
    abort 'not a thin 64-bit Mach-O file' unless u32(0) == 0xfeedfacf
    offset = 32
    @commands = Array.new(u32(16)) do
      command = [u32(offset), offset]
      offset += u32(offset + 4)
      command
    end
    @segments = commands_of(LC_SEGMENT_64).map { |at| segment(at) }
  end

  def u16(at) = data[at, 2].unpack1('S<')
  def u32(at) = data[at, 4].unpack1('L<')
  def u64(at) = data[at, 8].unpack1('Q<')
  def name16(at) = data[at, 16].unpack1('Z16')
  def commands_of(id) = commands.select { |cmd, _| cmd == id }.map { |_, at| at }

  def segment(at)
    sections = Array.new(u32(at + 64)) do |i|
      header = at + 72 + i * 80
      Section.new(name16(header), u64(header + 32), u64(header + 40), u32(header + 48), u32(header + 64), header)
    end
    Segment.new(name16(at + 8), u64(at + 24), u64(at + 32), u64(at + 40), u32(at + 60), sections, at)
  end

  def symbol(wanted)
    at = commands_of(LC_SYMTAB).first or return
    symoff, nsyms, stroff = u32(at + 8), u32(at + 12), u32(at + 16)
    nsyms.times do |i|
      entry = symoff + i * 16
      return u64(entry + 8) if data[stroff + u32(entry), wanted.bytesize + 1] == "#{wanted}\0"
    end
    nil
  end

  def entry_offset
    at = commands_of(LC_UNIXTHREAD).first or return
    register = PC_REGISTER[u32(at + 8)] or return
    at + 16 + register * 8
  end

  def segment_named(name) = segments.find { |s| s.name == name }

  def symbol_pointer_sections
    segments.flat_map(&:sections).select { |s| SYMBOL_POINTER_SECTION_TYPES.include?(s.flags & 0xff) }
  end

  # file offset of the count of chain starts, one per segment
  def chain_starts
    header = fixups_header
    header && header + u32(header + 4)
  end

  def fixups_header
    at = commands_of(LC_DYLD_CHAINED_FIXUPS).first
    at && u32(at + 8)
  end

  # [file offset, pointer format] of every location on a fixup chain
  def fixups
    starts = chain_starts or return []
    Array.new(u32(starts)) do |index|
      relative = u32(starts + 4 + index * 4)
      next [] if relative.zero?
      info = starts + relative
      page_size, format, pages = u16(info + 4), u16(info + 6), u16(info + 20)
      abort "unexpected chained pointer format #{format}" unless [2, 6].include?(format)
      Array.new(pages) do |page|
        start = u16(info + 22 + page * 2)
        next [] if start == 0xffff
        at = segments[index].fileoff + page * page_size + start
        chain = []
        loop do
          chain << [at, format]
          step = (u64(at) >> 51) & 0xfff
          break if step.zero?
          at += step * 4
        end
        chain
      end
    end.flatten(2)
  end
end

def rebases_in_range?(image)
  base = image.segments.find { |s| s.name == '__TEXT' }.vmaddr
  limit = image.segments.map { |s| s.vmaddr + s.vmsize }.max
  fixups = image.fixups
  !fixups.empty? && fixups.all? do |at, format|
    value = image.u64(at)
    target = value & 0xf_ffff_ffff
    target += base if format == 6
    (value >> 63).zero? && target >= base && target < limit
  end
end

def data_sections(image)
  image.segment_named('__DATA')&.sections.to_a.sort_by(&:addr)
end

def segments_disjoint?(image)
  image.segments.sort_by(&:vmaddr).each_cons(2).all? { |a, b| a.vmaddr + a.vmsize <= b.vmaddr }
end

def symbol_pointers_fixed_up?(image)
  sections = image.symbol_pointer_sections
  return image.u32(4) == CPU_TYPE_ARM64 if sections.empty?

  chained = image.fixups.to_h { |at, _| [at, true] }
  sections.all? do |section|
    section.offset.step(section.offset + section.size - 8, 8).all? { |at| image.u64(at).zero? || chained[at] }
  end
end

def protection(name, bit)
  [
    ->(i) { i.segment_named(name)&.then { |s| s.initprot & bit != 0 } },
    ->(i, d) { d[i.segment_named(name).header + 60, 4] = [i.segment_named(name).initprot & ~bit].pack('L<') }
  ]
end

# name => [check, how to break a copy of the image for it]
CHECKS = {
  'is an MH_DYLINKER' => [
    ->(i) { i.u32(12) == MH_DYLINKER },
    ->(_, d) { d[12, 4] = [MH_EXECUTE].pack('L<') }
  ],
  'has the CPU type of its entry state' => [
    ->(i) { (at = i.commands_of(LC_UNIXTHREAD).first) && THREAD_FLAVOR[i.u32(4)] == i.u32(at + 8) },
    ->(i, d) { d[4, 4] = [i.u32(4) == CPU_TYPE_X86_64 ? CPU_TYPE_ARM64 : CPU_TYPE_X86_64].pack('L<') }
  ],
  'has no overlapping segments' => [
    ->(i) { segments_disjoint?(i) },
    ->(i, d) { d[i.segments[1].header + 24, 8] = [i.segments[0].vmaddr].pack('Q<') }
  ],
  'has an executable __TEXT' => protection('__TEXT', VM_PROT_EXECUTE),
  'has a writable __DATA' => protection('__DATA', VM_PROT_WRITE),
  'has LC_UUID' => [
    ->(i) { !i.commands_of(LC_UUID).empty? },
    ->(i, d) { d[i.commands_of(LC_UUID).first, 4] = [0x7fffffff].pack('L<') }
  ],
  'imports nothing' => [
    ->(i) { i.commands_of(LC_LOAD_DYLIB).empty? && i.fixups_header && i.u32(i.fixups_header + 16).zero? },
    ->(i, d) { d[i.fixups_header + 16, 4] = [1].pack('L<') }
  ],
  'has no initializers' => [
    lambda do |i|
      i.commands_of(LC_ROUTINES_64).empty? &&
        i.segments.flat_map(&:sections).none? { |s| INITIALIZER_SECTION_TYPES.include?(s.flags & 0xff) }
    end,
    ->(i, d) { d[i.segments.flat_map(&:sections).first.header + 64, 4] = [0x9].pack('L<') }
  ],
  'starts at __dyld_start' => [
    ->(i) { i.entry_offset && i.u64(i.entry_offset) == i.symbol('__dyld_start') },
    ->(i, d) { d[i.entry_offset, 8] = [i.u64(i.entry_offset) + 4].pack('Q<') }
  ],
  'has __all_image_info first in __DATA' => [
    ->(i) { data_sections(i).first&.name == '__all_image_info' },
    ->(i, d) { d[data_sections(i).first.header, 16] = ['__other'].pack('a16') }
  ],
  'keeps every chained rebase inside the image' => [
    ->(i) { rebases_in_range?(i) },
    ->(i, d) { d[i.fixups.first.first, 5] = "\xff\xff\xff\xff\x0f".b }
  ],
  'has every symbol pointer on a chain' => [
    ->(i) { symbol_pointers_fixed_up?(i) },
    lambda do |i, d|
      section = i.symbol_pointer_sections.first or return :skip
      index = i.segments.index { |s| s.sections.include?(section) }
      d[i.chain_starts + 4 + index * 4, 4] = [0].pack('L<')
    end
  ]
}.freeze

path = ARGV.fetch(0) { abort 'usage: ruby tests/dyld4-layout.rb <dyld>' }
image = Image.new(File.binread(path))
failures = 0
CHECKS.each do |name, (check, breaker)|
  passed = check.call(image)
  broken = image.data.dup
  skipped = passed && breaker.call(image, broken) == :skip
  caught = !skipped && passed && !check.call(Image.new(broken))
  failures += 1 unless passed && (skipped || caught)
  puts "#{passed ? 'PASS' : 'FAIL'} #{name}"
  if passed
    puts skipped ? "SKIP a broken copy fails: #{name}" : "#{caught ? 'PASS' : 'FAIL'} a broken copy fails: #{name}"
  end
end
puts "#{image.fixups.size} chained rebases" if image.fixups_header
exit(failures.zero? ? 0 : 1)
