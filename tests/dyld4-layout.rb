# The layout of a linked dyld4 dyld that the kernel side depends on: LC_UUID, no imports, no initializers,
# __dyld_start as the entry point, __all_image_info first in __DATA (mldr looks for it there) and every chained
# rebase inside the image. Each check must also fail on a copy of the input broken for it.
# Usage: ruby tests/dyld4-layout.rb <thin 64-bit dyld>

LC_SYMTAB = 0x2
LC_UNIXTHREAD = 0x5
LC_LOAD_DYLIB = 0xc
LC_SEGMENT_64 = 0x19
LC_ROUTINES_64 = 0x1a
LC_UUID = 0x1b
LC_DYLD_CHAINED_FIXUPS = 0x80000034
INITIALIZER_SECTION_TYPES = [0x9, 0x16].freeze # S_MOD_INIT_FUNC_POINTERS, S_INIT_FUNC_OFFSETS
PC_REGISTER = { 4 => 16, 6 => 32 }.freeze      # x86_64 rip, arm64 pc in the thread state

Segment = Struct.new(:name, :vmaddr, :vmsize, :fileoff, :sections)
Section = Struct.new(:name, :addr, :flags, :header)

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
      Section.new(name16(header), u64(header + 32), u32(header + 64), header)
    end
    Segment.new(name16(at + 8), u64(at + 24), u64(at + 32), u64(at + 40), sections)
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

  def fixups_header
    at = commands_of(LC_DYLD_CHAINED_FIXUPS).first
    at && u32(at + 8)
  end

  # [file offset, pointer format] of every location on a fixup chain
  def fixups
    header = fixups_header or return []
    starts = header + u32(header + 4)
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
  image.segments.find { |s| s.name == '__DATA' }&.sections.to_a.sort_by(&:addr)
end

# name => [check, how to break a copy of the image for it]
CHECKS = {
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
  ]
}.freeze

path = ARGV.fetch(0) { abort 'usage: ruby tests/dyld4-layout.rb <dyld>' }
image = Image.new(File.binread(path))
failures = 0
CHECKS.each do |name, (check, breaker)|
  passed = check.call(image)
  broken = image.data.dup
  breaker.call(image, broken) if passed
  caught = passed && !check.call(Image.new(broken))
  failures += 1 unless passed && caught
  puts "#{passed ? 'PASS' : 'FAIL'} #{name}"
  puts "#{caught ? 'PASS' : 'FAIL'} a broken copy fails: #{name}" if passed
end
puts "#{image.fixups.size} chained rebases" if image.fixups_header
exit(failures.zero? ? 0 : 1)
