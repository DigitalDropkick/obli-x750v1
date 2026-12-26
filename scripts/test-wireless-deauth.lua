local m=dofile("files/usr/share/ddk-field-console/operator-v3.lua")
local c={wireless_phys={{value="phy0",label="phy0 / shared channel",active=true},{value="phy1",label="phy1 / unused radio",active=false}}}
local function plan(o) return m.prepare("wireless.deauth",o,c) end
local p,e=plan({phy="phy0",channel=0,ap="38:94:ed:eb:59:82",client="00:00:00:00:00:00",count=10})
assert(p,e)
assert(p.argv[1]=="/usr/sbin/aireplay-ng" and p.argv[2]=="--deauth" and p.argv[3]=="10")
assert(p.argv[4]=="-a" and p.argv[5]=="38:94:ed:eb:59:82")
local has_ignore=false;for _,v in ipairs(p.argv) do if v=="--ignore-negative-one" then has_ignore=true end end
assert(has_ignore,"monitor interface channel is unknown; --ignore-negative-one is required")
local has_c=false;for _,v in ipairs(p.argv) do if v=="-c" then has_c=true end end
assert(not has_c,"broadcast deauth must not pass -c")
assert(p.argv[#p.argv]=="@MONITOR@")
local q=plan({phy="phy0",channel=0,ap="38:94:ed:eb:59:82",client="F0:9E:4A:4F:2A:68",count=5})
assert(q)
local found=false;for i,v in ipairs(q.argv) do if v=="-c" and q.argv[i+1]=="f0:9e:4a:4f:2a:68" then found=true end end
assert(found,"specific client must pass -c")
assert(not plan({phy="phy0",channel=0,ap="38:94:ed:eb:59:82",client="ff:ff:ff:ff:ff:ff",count=5}),"broadcast client rejected")
assert(not plan({phy="phy0",channel=0,ap="38:94:ed:eb:59:82",client="01:00:5e:00:00:01",count=5}),"multicast client rejected")
assert(not plan({phy="phy0",channel=0,ap="38:94:ed:eb:59:82",client="38:94:ed:eb:59:82",count=5}),"ap==client rejected")
assert(not plan({phy="phy0",channel=6,ap="38:94:ed:eb:59:82",client="00:00:00:00:00:00",count=5}),"active radio rejects channel change")
assert(plan({phy="phy1",channel=36,ap="38:94:ed:eb:59:82",client="00:00:00:00:00:00",count=5}),"unused radio accepts channel")
print("DDK_WIRELESS_DEAUTH_OK: broadcast, specific client, MAC guards, channel guard")
