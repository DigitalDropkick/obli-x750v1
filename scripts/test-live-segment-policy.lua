localpolicy = dofile('files/usr/share/ddk-field-console/runtime-policy.lua')

local function completed(current, active)
	local result = localpolicy.ring_completed(current, active)
	return table.concat(result, ',')
end

local only_zero = {['capture.pcap0'] = {size = 100, mtime = 1}}
assert(localpolicy.ring_active(only_zero, {}, nil) == 'capture.pcap0')
assert(completed(only_zero, 'capture.pcap0') == '')

local previous = {['capture.pcap0'] = {size = 100, mtime = 1}}
local rotated = {
	['capture.pcap0'] = {size = 100, mtime = 1},
	['capture.pcap1'] = {size = 20, mtime = 2},
}
assert(localpolicy.ring_active(rotated, previous, 'capture.pcap0') == 'capture.pcap1')
assert(completed(rotated, 'capture.pcap1') == 'capture.pcap0')
assert(localpolicy.ring_active(rotated, rotated, 'capture.pcap1') == 'capture.pcap1')
assert(completed(rotated, 'capture.pcap1') == 'capture.pcap0')

local wrapped_previous = {
	['capture.pcap0'] = {size = 100, mtime = 1},
	['capture.pcap1'] = {size = 100, mtime = 2},
}
local wrapped = {
	['capture.pcap0'] = {size = 10, mtime = 3},
	['capture.pcap1'] = {size = 100, mtime = 2},
}
assert(localpolicy.ring_active(wrapped, wrapped_previous, 'capture.pcap1') == 'capture.pcap0')
assert(completed(wrapped, 'capture.pcap0') == 'capture.pcap1')

local busy_previous = {
	['capture.pcap0'] = {size = 100, mtime = 1},
	['capture.pcap1'] = {size = 100, mtime = 1},
	['capture.pcap2'] = {size = 100, mtime = 2},
}
local busy_current = {
	['capture.pcap0'] = {size = 90, mtime = 4},
	['capture.pcap1'] = {size = 80, mtime = 5},
	['capture.pcap2'] = {size = 100, mtime = 2},
}
assert(localpolicy.ring_active(busy_current, busy_previous, 'capture.pcap2') == 'capture.pcap1')
assert(localpolicy.ring_active(rotated, {}, nil) == 'capture.pcap1')

local manifest = table.concat({
	'ap-ch6-r1.pcap\t6\tfirst AP\t24',
	'not-a-segment.txt\t1\tignored\t99',
	'ap-ch11-r2.pcap	11	second AP	42',
	'phy0-f2412-ch1-r1.pcap	phy0	2412	1	24',
	'phy1-f2412-ch1-r1.pcap	phy1	2412	1	24',
	'../ap-ch1-r9.pcap	1	traversal	10',
}, '\n') .. '\n'
assert(table.concat(localpolicy.continuous_segments(manifest), ',') == 'ap-ch6-r1.pcap,ap-ch11-r2.pcap,phy0-f2412-ch1-r1.pcap,phy1-f2412-ch1-r1.pcap')
assert(table.concat(localpolicy.continuous_segments(nil), ',') == '')

print('DDK_LIVE_SEGMENT_POLICY_OK: initial writer, rotation, quiet capture, wraparound, completion manifest')
