-- Wireshark dissector for LEGO Wireless Protocol v3
-- Copyright (C) 2018,2021 David Lechner <david@lechnology.com>
--
-- This program is free software; you can redistribute it and/or modify
-- it under the terms of the GNU General Public License as published by
-- the Free Software Foundation; either version 2 of the License, or
-- (at your option) any later version.
--
-- This program is distributed in the hope that it will be useful,
-- but WITHOUT ANY WARRANTY; without even the implied warranty of
-- MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
-- GNU General Public License for more details.
--
-- You should have received a copy of the GNU General Public License along
-- with this program; if not, write to the Free Software Foundation, Inc.,
-- 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

-- Usage:
--
-- Start from the command line: wireshark -X lua_script:lwp3_dissector.lua
--
-- Or place file in "Personal Lua Plugins" directory found under Help (menu) >
-- About Wireshark > Folders (tab). Then after the file has been placed there,
-- Analyze (menu) > Reload Lua Plugins.



-- Wireshark 4.x embeds Lua 5.4, which dropped the bit32 library that was
-- available in Lua 5.2/5.3.  Provide the handful of functions used here so the
-- dissector keeps working on both old and new versions of Wireshark.
if not bit32 then
    bit32 = {}
    -- load() keeps the 5.3+ bitwise operators out of the source so that this
    -- file still parses on Lua 5.2.
    bit32.band = load("return function(a, b) return (a & b) & 0xffffffff end")()
    bit32.rshift = load("return function(a, n) return (a >> n) & 0xffffffff end")()
end


---- Protocol: declare the names we will see in Wireshark ---

local lwp3_proto = Proto("LWP3", "LEGO Wireless Protocol v3 Hub Service")

-- Common Message Header
-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#common-message-header
lwp3_proto.fields.msg_len = ProtoField.uint16("lwp3.msg_len", "Message length", base.DEC)
lwp3_proto.fields.hub_id = ProtoField.uint8("lwp3.hub_id", "Hub ID", base.HEX)
lwp3_proto.fields.msg_type = ProtoField.uint8("lwp3.msg_type", "Message Type", base.HEX)


-- Hub Property Message
-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#hub-property-message-format
lwp3_proto.fields.property = ProtoField.uint8("lwp3.property", "Property", base.HEX)
lwp3_proto.fields.operation = ProtoField.uint8("lwp3.operation", "Property Operation", base.HEX)


-- Hub Property Payload
-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#hub-property-payload
lwp3_proto.fields.hub_prop_adv_name = ProtoField.string("lwp3.hub_prop.adv_name", "Advertising Name")
lwp3_proto.fields.hub_prop_btn_state = ProtoField.int8("lwp3.hub_prop.btn_state", "Button State", base.DEC)
lwp3_proto.fields.hub_prop_fw_ver = ProtoField.string("lwp3.hub_prop.fw_ver", "Firmware Version")
lwp3_proto.fields.hub_prop_hw_ver = ProtoField.string("lwp3.hub_prop.hw_ver", "Hardware Version")
lwp3_proto.fields.hub_prop_rssi = ProtoField.int8("lwp3.hub_prop.rssi", "RSSI", base.DEC)
lwp3_proto.fields.hub_prop_batt_pct = ProtoField.int8("lwp3.hub_prop.batt_pct", "Battery Percent", base.DEC)
lwp3_proto.fields.hub_prop_batt_type = ProtoField.uint8("lwp3.hub_prop.batt_type", "Battery Type", base.HEX)
lwp3_proto.fields.hub_prop_mfg = ProtoField.string("lwp3.hub_prop.mfg", "Manufacturer")
lwp3_proto.fields.hub_prop_radio_ver = ProtoField.string("lwp3.hub_prop.radio_ver", "Radio Firmware Version")
lwp3_proto.fields.hub_prop_lwp_ver = ProtoField.string("lwp3.hub_prop.lwp_ver", "LEGO Wireless Protocol Version")
lwp3_proto.fields.hub_prop_sys_type_id = ProtoField.uint8("lwp3.hub_prop.sys_type_id", "System Type ID", base.HEX)
lwp3_proto.fields.hub_prop_hw_net_id = ProtoField.uint8("lwp3.hub_prop.hw_net_id", "Hardware Network ID", base.DEC)
lwp3_proto.fields.hub_prop_bd_addr = ProtoField.ether("lwp3.hub_prop.bd_addr", "Bluetooth Address")
lwp3_proto.fields.hub_prop_loader_bd_addr = ProtoField.ether("lwp3.hub_prop.loader_bd_addr", "Bootloader Bluetooth Address")
lwp3_proto.fields.hub_prop_hw_net_fam = ProtoField.uint8("lwp3.hub_prop.hw_net_fam", "Hardware Network Family", base.HEX)
lwp3_proto.fields.hub_prop_charging = ProtoField.uint8("lwp3.hub_prop.charging", "Battery Charging Status", base.HEX)
lwp3_proto.fields.hub_prop_charge_voltage = ProtoField.uint8("lwp3.hub_prop.charge_voltage", "Battery Charge Voltage Present", base.HEX)
lwp3_proto.fields.hub_prop_volume = ProtoField.uint8("lwp3.hub_prop.volume", "Volume", base.DEC)
lwp3_proto.fields.hub_prop_bim_ver = ProtoField.uint32("lwp3.hub_prop.bim_ver", "BIM Version", base.HEX)
lwp3_proto.fields.hub_prop_charge_time = ProtoField.uint32("lwp3.hub_prop.charge_time", "Remaining Charge Time (s)", base.DEC)
lwp3_proto.fields.hub_prop_batt_temp = ProtoField.int32("lwp3.hub_prop.batt_temp", "Battery Temperature", base.DEC)
lwp3_proto.fields.hub_prop_charger_max = ProtoField.uint32("lwp3.hub_prop.charger_max", "Charger Max Current (mA)", base.DEC)
lwp3_proto.fields.hub_prop_variant = ProtoField.uint8("lwp3.hub_prop.variant", "Variant ID", base.DEC)
lwp3_proto.fields.hub_prop_batt_mv = ProtoField.uint32("lwp3.hub_prop.batt_mv", "Battery Voltage (mV)", base.DEC)
lwp3_proto.fields.hub_prop_batt_ma = ProtoField.uint32("lwp3.hub_prop.batt_ma", "Battery Current (mA)", base.DEC)
lwp3_proto.fields.hub_prop_unknown = ProtoField.bytes("lwp3.hub_prop.unknown", "Payload", base.SPACE)

-- Hub Actions
lwp3_proto.fields.hub_action = ProtoField.uint8("lwp3.hub_action", "Action", base.HEX)

-- Hub Alerts
-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#hub-alerts
lwp3_proto.fields.hub_alert_type = ProtoField.uint8("lwp3.hub_alert.type", "Alert Type", base.HEX)
lwp3_proto.fields.hub_alert_op = ProtoField.uint8("lwp3.hub_alert.op", "Alert Operation", base.HEX)
lwp3_proto.fields.hub_alert_payload = ProtoField.uint8("lwp3.hub_alert.payload", "Alert Payload", base.HEX)

-- Hub Attached I/O
-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#hub-attached-i-o
lwp3_proto.fields.hub_io_port_id = ProtoField.uint8("lwp3.hub_io.port_id", "Port ID", base.HEX)
lwp3_proto.fields.hub_io_event = ProtoField.uint8("lwp3.hub_io.event", "Event", base.HEX)
lwp3_proto.fields.hub_io_type_id = ProtoField.uint16("lwp3.hub_io.type_id", "IO Type ID", base.HEX)
lwp3_proto.fields.hub_io_hw_ver = ProtoField.string("lwp3.hub_io.hw_ver", "Hardware Version")
lwp3_proto.fields.hub_io_sw_ver = ProtoField.string("lwp3.hub_io.sw_ver", "Software Version")
lwp3_proto.fields.hub_io_port_id_a = ProtoField.uint8("lwp3.hub_io.port_id_a", "Port ID A", base.HEX)
lwp3_proto.fields.hub_io_port_id_b = ProtoField.uint8("lwp3.hub_io.port_id_b", "Port ID B", base.HEX)

-- Generic Error
lwp3_proto.fields.error_code = ProtoField.uint8("lwp3.error_code", "Error Code", base.HEX)

-- Firmware commands
lwp3_proto.fields.safety_string = ProtoField.string("lwp3.safety_string", "Safety String")
lwp3_proto.fields.btc_discoverable_time = ProtoField.int32("lwp3.btc_discoverable_time", "Discoverable Time (s)", base.DEC)

-- Port commands
lwp3_proto.fields.port_id = ProtoField.uint8("lwp3.port_id", "Port ID", base.DEC)
lwp3_proto.fields.port_mode = ProtoField.uint8("lwp3.port_mode", "Mode", base.DEC)
lwp3_proto.fields.port_delta_interval = ProtoField.uint32("lwp3.port_delta_interval", "Delta Interval", base.DEC)
lwp3_proto.fields.port_notification_enabled = ProtoField.uint8("lwp3.port_notification_enabled", "Notification Enabled", base.DEC)
lwp3_proto.fields.port_data = ProtoField.bytes("lwp3.port_data", "Data", base.SPACE)
lwp3_proto.fields.port_startup_and_completion = ProtoField.uint8("lwp3.port_startup_and_completion", "Startup and Completion", base.HEX)
lwp3_proto.fields.port_output_subcommand = ProtoField.uint8("lwp3.port_output_subcommand", "Subcommand", base.HEX)
lwp3_proto.fields.port_payload = ProtoField.bytes("lwp3.port_payload", "Payload", base.SPACE)
lwp3_proto.fields.port_info_type = ProtoField.uint8("lwp3.port_info_type", "Info Type", base.HEX)
lwp3_proto.fields.port_feedback = ProtoField.uint8("lwp3.port_feedback", "Feedback", base.HEX)
lwp3_proto.fields.virt_port_command = ProtoField.uint8("lwp3.virt_port_command", "Command", base.HEX)
lwp3_proto.fields.port_capabilities = ProtoField.uint8("lwp3.port_capabilities", "Capabilities", base.HEX)
lwp3_proto.fields.port_mode_count = ProtoField.uint8("lwp3.port_mode_count", "Mode Count", base.DEC)
lwp3_proto.fields.port_input_modes = ProtoField.uint16("lwp3.port_input_modes", "Input Modes", base.HEX)
lwp3_proto.fields.port_output_modes = ProtoField.uint16("lwp3.port_output_modes", "Output Modes", base.HEX)
lwp3_proto.fields.port_mode_combination = ProtoField.uint16("lwp3.port_mode_combination", "Mode Combination", base.HEX)
lwp3_proto.fields.port_mode_info_type = ProtoField.uint8("lwp3.port_mode_info_type", "Mode Info Type", base.HEX)
lwp3_proto.fields.port_mode_name = ProtoField.string("lwp3.port_mode_name", "Name")
lwp3_proto.fields.port_mode_symbol = ProtoField.string("lwp3.port_mode_symbol", "Symbol")
lwp3_proto.fields.port_mode_min = ProtoField.float("lwp3.port_mode_min", "Minimum")
lwp3_proto.fields.port_mode_max = ProtoField.float("lwp3.port_mode_max", "Maximum")
lwp3_proto.fields.port_mode_input_mapping = ProtoField.uint8("lwp3.port_mode_input_mapping", "Input Mapping", base.HEX)
lwp3_proto.fields.port_mode_output_mapping = ProtoField.uint8("lwp3.port_mode_output_mapping", "Output Mapping", base.HEX)
lwp3_proto.fields.port_mode_motor_bias = ProtoField.uint8("lwp3.port_mode_motor_bias", "Motor Bias", base.DEC)
lwp3_proto.fields.port_mode_capability_bits = ProtoField.bytes("lwp3.port_mode_capability_bits", "Capability Bits", base.SPACE)
lwp3_proto.fields.port_mode_datasets = ProtoField.uint8("lwp3.port_mode_datasets", "Datasets", base.DEC)
lwp3_proto.fields.port_mode_dataset_type = ProtoField.uint8("lwp3.port_mode_dataset_type", "Dataset Type", base.HEX)
lwp3_proto.fields.port_mode_figures = ProtoField.uint8("lwp3.port_mode_figures", "Total Figures", base.DEC)
lwp3_proto.fields.port_mode_decimals = ProtoField.uint8("lwp3.port_mode_decimals", "Decimals", base.DEC)
lwp3_proto.fields.port_combo_subcommand = ProtoField.uint8("lwp3.port_combo_subcommand", "Subcommand", base.HEX)
lwp3_proto.fields.port_combo_index = ProtoField.uint8("lwp3.port_combo_index", "Combination Index", base.DEC)
lwp3_proto.fields.port_combo_mode_dataset = ProtoField.uint8("lwp3.port_combo_mode_dataset", "Mode/Dataset", base.HEX)
lwp3_proto.fields.port_combo_multi_update = ProtoField.uint8("lwp3.port_combo_multi_update", "Multi-Update Enabled", base.DEC)
lwp3_proto.fields.port_combo_dataset_bitmask = ProtoField.uint16("lwp3.port_combo_dataset_bitmask", "Dataset Bitmask", base.HEX)

---- Enmerations: lookup tables for enum values ----

-- property operations are used by Hub Property (0x01) messages
-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#hub-property-operation
local operations = {
    [0x01] = "Set",
    [0x02] = "Enable Updates",
    [0x03] = "Disable Updates",
    [0x04] = "Reset",
    [0x05] = "Request Update",
    [0x06] = "Update",
}

-- https://lego.github.io/lego-ble-wireless-protocol-docs/2-Advertising.html#system-type-and-device-number
local system_types = {
    [0x0] = "LEGO WeDo 2.0",
    [0x1] = "LEGO DUPLO",
    [0x2] = "LEGO System",
    [0x3] = "LEGO SMART Play",
    [0x4] = "LEGO Technic",
    [0x5] = "LEGO Technic",
    [0x6] = "Non LPF",
    [0x7] = "Other 3rd Party",
}

local device_numbers = {
    [0x00] = "WeDo Hub",
    [0x20] = "Duplo Train",
    [0x21] = "Duplo Train (2024)",
    [0x40] = "Boost Hub",
    [0x41] = "2 Port Hub",
    [0x42] = "2 Port Handset",
    [0x43] = "LEGO Mario",
    [0x44] = "LEGO Luigi",
    [0x45] = "LEGO Peach",
    [0x60] = "LEGO SMART Brick",
    [0x80] = "Technic Medium Hub",
    [0x81] = "Technic Large Hub",
    [0x82] = "MINDSTORMS",
    [0x83] = "Technic Small Hub",
    [0x84] = "Technic Move Hub",
}

-- IO Type ID
-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#io-type-id
local type_ids = {
    [0x0000] = "None",
    [0x0001] = "Medium Motor",
    [0x0002] = "Train Motor",
    [0x0003] = "Unknown",
    [0x0004] = "Unknown",
    [0x0005] = "Unknown",
    [0x0006] = "Unknown",
    [0x0007] = "Unknown",
    [0x0008] = "Lights",
    [0x0009] = "Unknown",
    [0x000A] = "Unknown",
    [0x000B] = "Unknown",
    [0x000C] = "Unknown",
    [0x000D] = "Unknown",
    [0x000E] = "Unknown",
    [0x000F] = "Unknown",
    [0x0010] = "Unknown",
    [0x0011] = "Unknown",
    [0x0012] = "Unknown",
    [0x0013] = "Unknown",
    [0x0014] = "Hub Battery Voltage",
    [0x0015] = "Hub Battery Current",
    [0x0016] = "Hub Piezo Buzzer",
    [0x0017] = "Hub Status Light",
    [0x0018] = "Unknown",
    [0x0019] = "Unknown",
    [0x001A] = "Unknown",
    [0x001B] = "Unknown",
    [0x001C] = "Unknown",
    [0x001D] = "EV3 Color Sensor",
    [0x001E] = "EV3 Ultrasonic Sensor",
    [0x001F] = "Unknown",
    [0x0020] = "EV3 Gyro Sensor",
    [0x0021] = "EV3 Infrared Sensor",
    [0x0022] = "WeDo 2.0 Tilt Sensor",
    [0x0023] = "WeDo 2.0 Motion Sensor",
    [0x0024] = "WeDo 2.0 Generic Sensor",
    [0x0025] = "BOOST Color and Distance Sensor",
    [0x0026] = "BOOST Interactive Motor",
    [0x0027] = "BOOST Move Hub Built-in Motor",
    [0x0028] = "BOOST Move Hub Built-in Tilt Sensor",
    [0x0029] = "DUPLO Train Motor",
    [0x002A] = "DUPLO Train Piezo Buzzer",
    [0x002B] = "DUPLO Train Color Sensor",
    [0x002C] = "DUPLO Train Speed",
    [0x002E] = "Technic Large Linear Motor",
    [0x002F] = "Technic XL Linear Motor",
    [0x0030] = "SPIKE Medium Angular Motor",
    [0x0031] = "SPIKE Large Angular Motor",
    [0x0032] = "Unknown",
    [0x0033] = "Unknown",
    [0x0034] = "Unknown",
    [0x0035] = "Unknown",
    [0x0036] = "Powered Up hub IMU gesture",
    [0x0037] = "Powered Up hub buttons (Handset)",
    [0x0038] = "Powered Up hub Bluetooth RSSI",
    [0x0039] = "Powered Up hub IMU accelerometer",
    [0x003A] = "Powered Up hub IMU gyro",
    [0x003B] = "Powered Up hub IMU position",
    [0x003C] = "Powered Up hub IMU temperature",
    [0x003D] = "SPIKE Color sensor",
    [0x003E] = "SPIKE Ultrasonic sensor",
    [0x003F] = "SPIKE Force sensor",
    [0x0040] = "Unknown",
    [0x0041] = "Unknown",
    [0x0042] = "Unknown",
    [0x0043] = "Unknown",
    [0x0044] = "Unknown",
    [0x0045] = "Unknown",
    [0x0046] = "Mario Unknown",
    [0x0047] = "Mario IMU",
    [0x0048] = "Unknown",
    [0x0049] = "Mario Color Barcode",
    [0x004A] = "Mario Pants",
    [0x004B] = "Technic Medium Angular Motor, gray",
    [0x004C] = "Technic Large Angular motor, gray",
    [0x004D] = "Unknown",
    [0x004E] = "Unknown",
    [0x004F] = "Unknown",
    [0x0050] = "Unknown",
    [0x0051] = "Unknown",
    [0x0052] = "Unknown",
    [0x0053] = "Unknown",
    [0x0054] = "Unknown",
    [0x0055] = "Mario Unknown",
    [0x0056] = "Technic Move hub built-in drive motor",
    [0x0057] = "Technic Move hub built-in steering motor",
    [0x0058] = "Technic Move hub 6-LED array",
    [0x0059] = "Technic Move hub play VM",
    [0x005A] = "Unknown",
    [0x005B] = "Unknown",
    [0x005C] = "Technic Move hub activity counters",
    [0x005D] = "Technic Move hub IMU orientation",
    [0x005E] = "Technic Move hub IMU gesture bitmap",
    [0x005F] = "Unknown",
}

-- https://lego.github.io/lego-ble-wireless-protocol-docs/2-Advertising.html#lst-net
local last_network_ids = {
    [0] = "Unknown",
    [251] = "DEFAULT 1, Locked",
    [252] = "DEFAULT 2, NOT Locked",
    [253] = "DEFAULT 3, RSSI Dependent",
    [254] = "DEFAULT 4, DISABLE H/W Network",
    [255] = "DON’T CARE - NOT Implemented",
}

local error_code = {
    [0x01] = "ACK",
    [0x02] = "NACK",
    [0x03] = "Buffer Overflow",
    [0x04] = "Timeout",
    [0x05] = "Command NOT recognized",
    [0x06] = "Invalid use (e.g. parameter error(s)",
    [0x07] = "Overcurrent",
    [0x08] = "Internal ERROR",
}

---- generic helper functions -----

--- join_flags joins the text representation of bit flags with a delimiter.
-- @param value         the value containg bit flags
-- @param map           a table mapping bit flags to strings
-- @param delimiter     a string that will inserted inbetween the text values
-- @return              a string like
function join_flags(value, map, delimeter)
    local list = {}

    for k, v in pairs(map) do
        if bit32.band(value, k) ~= 0 then
            table.insert(list, v)
        end
    end

    return table.concat(list, delimeter)
end

---- Value parsers: parse single values and add them to the tree ----

-- parses a string
function parse_string(range, offset, subtree, field)
    local range = range:range(offset, range:len() - offset)
    local value = range:string()
    subtree:add_le(field, range, value)
end

-- parses a 1-byte signed integer
function parse_int8(range, offset, subtree, field)
    local range = range:range(offset, 1)
    local value = range:le_int()
    subtree:add_le(field, range, value)
end

-- parses a 1-byte unsigned integer
function parse_uint8(range, offset, subtree, field)
    local range = range:range(offset, 1)
    local value = range:le_uint()
    subtree:add_le(field, range, value)
end

-- parses a 2-byte unsigned integer
function parse_uint16(range, offset, subtree, field)
    local range = range:range(offset, 2)
    local value = range:le_uint()
    subtree:add_le(field, range, value)
end

-- parses a 4-byte unsigned integer
function parse_uint32(range, offset, subtree, field)
    local range = range:range(offset, 4)
    local value = range:le_uint()
    subtree:add_le(field, range, value)
end

-- parses an unsigned integer that takes up the rest of the message
-- (used where the docs and real hubs may disagree on the width)
function parse_uint_rest(range, offset, subtree, field)
    local range = range:range(offset, range:len() - offset)
    local value = range:le_uint()
    subtree:add_le(field, range, value)
end

-- parses a signed integer that takes up the rest of the message
function parse_int_rest(range, offset, subtree, field)
    local range = range:range(offset, range:len() - offset)
    local value = range:le_int()
    subtree:add_le(field, range, value)
end

-- parses bytes that take up the rest of the message
function parse_bytes_rest(range, offset, subtree, field)
    subtree:add(field, range:range(offset, range:len() - offset))
end

-- parses a 4-byte version number and format's it using LEGO's weird 0.0.00.0000 format
-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#version-number-encoding
function parse_version(range, offset, subtree, field)
    local bcd = range:range(offset + 3, 1):le_uint()
    local major = bit32.rshift(bcd, 4)
    local minor = bit32.band(bcd, 0xf)
    bcd = range:range(offset + 2, 1):le_uint()
    local bug_fix = bit32.rshift(bcd, 4) * 10 + bit32.band(bcd, 0xf)
    bcd = range:range(offset + 1, 1):le_uint()
    local build = bit32.rshift(bcd, 4) * 1000 + bit32.band(bcd, 0xf) * 100
    bcd = range:range(offset, 1):le_uint()
    build = build + bit32.rshift(bcd, 4) * 10 + bit32.band(bcd, 0xf)
    local value = string.format("%d.%d.%02d.%04d", major, minor, bug_fix, build)
    subtree:add_le(field, range:range(offset, 4), value)
end

-- parses a 2-byte version number in BCD format
-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#lwp-version-number-encoding
function parse_lwp_version(range, offset, subtree, field)
    local major = range:range(offset + 1, 1):le_uint()
    local minor = range:range(offset, 1):le_uint()
    local value = string.format("%x.%02x", major, minor)
    subtree:add_le(field, range:range(offset, 2), value)
end

-- parses a 1-byte unsigned integer as a Battery Type
function parse_batt_type(range, offset, subtree, field)
    local range = range:range(offset, 1)
    local value = range:le_uint()
    local batt_type_tree = subtree:add_le(field, range, value)

    local batt_type = {
        [0x00] = "Normal",
        [0x01] = "Rechargeable",
    }
    batt_type_tree:append_text(" (" .. batt_type[value] .. ")")
end

-- parses a 1-byte unsigned integer as a Network ID
function parse_net_id(range, offset, subtree, field)
    local range = range:range(offset, 1)
    local value = range:le_uint()
    local net_id_tree = subtree:add_le(field, range, value)

    net_id_tree:append_text(" (" .. (last_network_ids[value] or "Last Connection") .. ")")
end

-- parses a 6-byte Bluetooth address
function parse_bd_addr(range, offset, subtree, field)
    local range = range:range(offset, 6)
    local value = range:ether()
    subtree:add_le(field, range, value)
end

-- parses a 1-byte device id
function parse_sys_type_id(range, offset, subtree, field)
    local range = range:range(offset, 1)
    local value = range:le_uint()
    local sys_type_id_tree = subtree:add_le(field, range, value)
    sys_type_id_tree:append_text(" (" .. (device_numbers[value] or "Unknown") .. ")")
end

-- parses a 1-byte port id
function parse_port_id(range, offset, subtree, field)
    local range = range:range(offset, 1)
    local value = range:le_int()
    local port_id_tree = subtree:add_le(field, range, value)
end

-- parses a 2-byte type id
function parse_type_id(range, offset, subtree, field)
    local range = range:range(offset, 2)
    local value = range:le_int()
    local type_id_tree = subtree:add_le(field, range, value)
    type_id_tree:append_text(" (" .. (type_ids[value] or "Unknown") .. ")")
end

-- parses a 1-byte info type
function parse_port_info_type(range, offset, subtree, field)
    local range = range:range(offset, 1)
    local value = range:le_uint()
    local tree = subtree:add_le(field, range, value)

    local info_type = {
        [0x00] = "Port Value",
        [0x01] = "Mode Info",
        [0x02] = "Possible Mode Combinations",
    }

    tree:append_text(" (" .. (info_type[value] or "Unknown") .. ")")
end

-- parses a 1-byte port output feedback
function parse_port_feedback(range, offset, subtree, field)
    local range = range:range(offset, 1)
    local value = range:le_uint()
    local tree = subtree:add_le(field, range, value)

    local feedback = {
        [0x01] = "Buffer Empty + Command In Progress",
        [0x02] = "Buffer Empty + Command Completed",
        [0x04] = "Current Command(s) Discarded",
        [0x08] = "Idle",
        [0x10] = "Busy/Full",
    }

    tree:append_text(" (" .. join_flags(value, feedback, "|") .. ")")
end

---- Message parsers: parse the data of specific message types ----

-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#hub-property-reference
local hub_properties = {
    [0x01] = {
        name = "Advertising Name",
        field = lwp3_proto.fields.hub_prop_adv_name,
        parse_update_payload = parse_string,
    },
    [0x02] = {
        name = "Button",
        field = lwp3_proto.fields.hub_prop_btn_state,
        parse_update_payload = parse_uint8,
    },
    [0x03] = {
        name = "FW Version",
        field = lwp3_proto.fields.hub_prop_fw_ver,
        parse_update_payload = parse_version,
    },
    [0x04] = {
        name = "HW Version",
        field = lwp3_proto.fields.hub_prop_hw_ver,
        parse_update_payload = parse_version,
    },
    [0x05] = {
        name = "RSSI",
        field = lwp3_proto.fields.hub_prop_rssi,
        parse_update_payload = parse_int8,
    },
    [0x06] = {
        name = "Battery Voltage",
        field = lwp3_proto.fields.hub_prop_batt_pct,
        parse_update_payload = parse_uint8,
    },
    [0x07] = {
        name = "Battery Type",
        field = lwp3_proto.fields.hub_prop_batt_type,
        parse_update_payload = parse_batt_type,
    },
    [0x08] = {
        name = "Manufacturer Name",
        field = lwp3_proto.fields.hub_prop_mfg,
        parse_update_payload = parse_string,
    },
    [0x09] = {
        name = "Radio Firmware Version",
        field = lwp3_proto.fields.hub_prop_radio_ver,
        parse_update_payload = parse_string,
    },
    [0x0A] = {
        name = "LEGO Wireless Protocol Version",
        field = lwp3_proto.fields.hub_prop_lwp_ver,
        parse_update_payload = parse_lwp_version,
    },
    [0x0B] = {
        name = "System Type ID",
        field = lwp3_proto.fields.hub_prop_sys_type_id,
        parse_update_payload = parse_sys_type_id,
    },
    [0x0C] = {
        name = "H/W Network ID",
        field = lwp3_proto.fields.hub_prop_hw_net_id,
        parse_update_payload = parse_net_id,
    },
    [0x0D] = {
        name = "Primary MAC Address",
        field = lwp3_proto.fields.hub_prop_bd_addr,
        parse_update_payload = parse_bd_addr,
    },
    [0x0E] = {
        name = "Secondary MAC Address",
        field = lwp3_proto.fields.hub_prop_loader_bd_addr,
        parse_update_payload = parse_bd_addr,
    },
    [0x0F] = {
        name = "Hardware Network Family",
        field = lwp3_proto.fields.hub_prop_hw_net_fam,
        parse_update_payload = parse_uint8,
    },
    [0x10] = {
        name = "Battery Charging Status",
        field = lwp3_proto.fields.hub_prop_charging,
        parse_update_payload = parse_uint8,
    },
    [0x11] = {
        name = "Battery Charge Voltage Present",
        field = lwp3_proto.fields.hub_prop_charge_voltage,
        parse_update_payload = parse_uint8,
    },
    [0x12] = {
        name = "Speaker Volume",
        field = lwp3_proto.fields.hub_prop_volume,
        parse_update_payload = parse_uint8,
    },
    [0x13] = {
        name = "BIM Version",
        field = lwp3_proto.fields.hub_prop_bim_ver,
        parse_update_payload = parse_uint_rest,
    },
    [0x14] = {
        name = "Remaining Charge Time",
        field = lwp3_proto.fields.hub_prop_charge_time,
        parse_update_payload = parse_uint_rest,
    },
    [0x15] = {
        name = "Battery Temperature",
        field = lwp3_proto.fields.hub_prop_batt_temp,
        parse_update_payload = parse_int_rest,
    },
    [0x16] = {
        name = "Charger Max Current",
        field = lwp3_proto.fields.hub_prop_charger_max,
        parse_update_payload = parse_uint_rest,
    },
    [0x17] = {
        name = "Variant ID",
        field = lwp3_proto.fields.hub_prop_variant,
        parse_update_payload = parse_uint8,
    },
    [0x18] = {
        name = "Battery Voltage (mV)",
        field = lwp3_proto.fields.hub_prop_batt_mv,
        parse_update_payload = parse_uint_rest,
    },
    [0x19] = {
        name = "Battery Current (mA)",
        field = lwp3_proto.fields.hub_prop_batt_ma,
        parse_update_payload = parse_uint_rest,
    },
}

-- Parses a hub property (0x01) message
function parse_hub_prop(range, subtree)
    local prop_range = range:range(0, 1)
    local prop = prop_range:le_uint()
    local prop_tree = subtree:add_le(lwp3_proto.fields.property, prop_range, prop)
    local prop_info = hub_properties[prop] or {
        name = "Unknown",
        field = lwp3_proto.fields.hub_prop_unknown,
        parse_update_payload = parse_bytes_rest,
    }
    prop_tree:append_text(" (" .. prop_info.name .. ")")

    local operation_range = range:range(1, 1)
    local operation = operation_range:le_uint()
    local operation_tree = subtree:add_le(lwp3_proto.fields.operation, operation_range, operation)
    operation_tree:append_text(" (" .. (operations[operation] or "Unknown") .. ")")

    -- set (0x01) and update (0x06) have payload
    if (operation == 0x01 or operation == 0x06) and range:len() > 2 then
        prop_info.parse_update_payload(range, 2, subtree, prop_info.field)
    end
end

-- Parses a hub action (0x02) message
function parse_hub_action(range, subtree)
    local action_range = range:range(0, 1)
    local action_value = action_range:le_uint()
    local action_tree = subtree:add_le(lwp3_proto.fields.hub_action, action_range, action_value)

    local hub_action = {
        [0x01] = "Switch Off Hub",
        [0x02] = "Disconnect",
        [0x03] = "VCC Port Control On",
        [0x04] = "VCC Port Control Off",
        [0x05] = "Activate BUSY Indication",
        [0x06] = "Reset BUSY Indication",
        [0x07] = "Reboot",
        [0x08] = "Reset (soft reset)",
        [0x30] = "Hub Will Switch Off",
        [0x31] = "Hub Will Disconnect",
        [0x32] = "Hub Will Go Into Boot Mode",
        [0x34] = "Hub Will Reboot",
        [0x35] = "Hub Will Reset (soft)",
    }

    action_tree:append_text(" (" .. (hub_action[action_value] or "Unknown") .. ")")
end

-- Parses a hub alert (0x03) message
function parse_hub_alert(range, subtree)
    local alert_type_range = range:range(0, 1)
    local alert_type = alert_type_range:le_uint()
    local alert_type_tree = subtree:add_le(lwp3_proto.fields.hub_alert_type, alert_type_range, alert_type)
    -- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#alert-type
    local alert_types = {
        [0x01] = "Low Voltage",
        [0x02] = "High Current",
        [0x03] = "Low Signal Strength",
        [0x04] = "Over Power Condition",
        [0x05] = "Gyro Busy",
        [0x06] = "Rechargeable Battery Bad/Broken/Missing/Damaged",
        [0x07] = "Hub and/or Battery Temperature Too High",
    }
    alert_type_tree:append_text(" (" .. (alert_types[alert_type] or "Unknown") .. ")")

    local alert_op_range = range:range(1, 1)
    local alert_op = alert_op_range:le_uint()
    local alert_op_tree = subtree:add_le(lwp3_proto.fields.hub_alert_op, alert_op_range, alert_op)
    -- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#al-op
    local alert_ops = {
        [0x01] = "Enable Updates",
        [0x02] = "Disable Updates",
        [0x03] = "Request Updates",
        [0x04] = "Update",
    }
    alert_op_tree:append_text(" (" .. (alert_ops[alert_op] or "Unknown") .. ")")

    -- payload only exists in Downstream messages
    if range:len() <= 2 then
        return
    end

    local alert_payload_range = range:range(2, 1)
    local alert_payload = alert_payload_range:le_uint()
    local alert_payload_tree = subtree:add_le(lwp3_proto.fields.hub_alert_payload, alert_payload_range, alert_payload)
    -- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#al-pay
    local alert_payloads = {
        [0x00] = "Status OK",
        [0xFF] = "Alert!",
    }
    alert_payload_tree:append_text(" (" .. (alert_payloads[alert_payload] or "Unknown") .. ")")
end

-- Parses a Hub Attached I/O (0x04) message
function parse_hub_attached_io(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.hub_io_port_id)
    
    local event_range = range:range(1, 1)
    local event = event_range:le_uint()
    local event_tree = subtree:add_le(lwp3_proto.fields.hub_io_event, event_range, event)
    -- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#event
    local events = {
        [0x00] = "Detached I/O",
        [0x01] = "Attached I/O",
        [0x02] = "Attached Virtual I/O",
    }
    event_tree:append_text(" (" .. events[event] .. ")")

    if event == 0x01 or event == 0x02 then
        parse_type_id(range, 2, subtree, lwp3_proto.fields.hub_io_type_id)
    end

    if event == 0x01 then
        parse_version(range, 4, subtree, lwp3_proto.fields.hub_io_hw_ver)
        parse_version(range, 8, subtree, lwp3_proto.fields.hub_io_sw_ver)
    end
    
    if event == 0x02 then
        parse_port_id(range, 4, subtree, lwp3_proto.fields.hub_io_port_id_a)
        parse_port_id(range, 5, subtree, lwp3_proto.fields.hub_io_port_id_b)
    end
end

-- Parses hub error (0x05) message
function parse_error(range, subtree)
    local cmd_type_range = range:range(0, 1)
    local cmd_type = cmd_type_range:le_uint()
    local cmd_tree = subtree:add_le(lwp3_proto.fields.msg_type, cmd_type_range, cmd_type)
    local cmd_info = msg_types[cmd_type] and msg_types[cmd_type].name or "Unknown"
    cmd_tree:append_text(" (" .. cmd_info .. ")")

    local err_code_range = range:range(1, 1)
    local err_code = err_code_range:le_uint()
    local err_tree = subtree:add_le(lwp3_proto.fields.error_code, err_code_range, err_code)
    err_tree:append_text(" (" .. error_code[err_code] .. ")")
end

-- Parses a Go Into Boot Mode (0x10) message
function parse_fw_boot_mode(range, subtree)
    parse_string(range, 0, subtree, lwp3_proto.fields.safety_string)
end

-- Parses a Port Information Request (0x21) message
function parse_port_info_req(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)
    parse_port_info_type(range, 1, subtree, lwp3_proto.fields.port_info_type)
end

-- Parses a Port Input Format Setup (Single) (0x41) message
function parse_port_setup_single(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)
    parse_uint8(range, 1, subtree, lwp3_proto.fields.port_mode)
    parse_uint32(range, 2, subtree, lwp3_proto.fields.port_delta_interval)
    parse_uint8(range, 2, subtree, lwp3_proto.fields.port_notification_enabled)
end

-- Parses a Port Value (Single) (0x45) message
function parse_port_val_single(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)
    
    -- TODO: The interpretation of this data depends on previous messages
    -- received. There could also be additional ports in the same message.
    local data_range = range(1)
    local data_tree = subtree:add(lwp3_proto.fields.port_data, data_range)
    data_tree:append_text(" (" .. data_range:len() .. " bytes)")
end

-- Parses a Port Input Format (Single) (0x47) message
function parse_port_fmt_single(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)
    parse_uint8(range, 1, subtree, lwp3_proto.fields.port_mode)
    parse_uint32(range, 2, subtree, lwp3_proto.fields.port_delta_interval)
    parse_uint8(range, 2, subtree, lwp3_proto.fields.port_notification_enabled)
end

-- mode information types
-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#mode-information-types
local mode_info_types = {
    [0x00] = "NAME",
    [0x01] = "RAW",
    [0x02] = "PCT",
    [0x03] = "SI",
    [0x04] = "SYMBOL",
    [0x05] = "MAPPING",
    [0x06] = "Used internally",
    [0x07] = "Motor Bias",
    [0x08] = "Capability Bits",
    [0x80] = "VALUE FORMAT",
}

-- Port Input Format Setup (CombinedMode) subcommands
local combo_subcommands = {
    [0x01] = "Set ModeAndDataSet Combination(s)",
    [0x02] = "Lock LPF2 Device for Setup",
    [0x03] = "Unlock and Start with Updates Enabled",
    [0x04] = "Unlock and Start without Updates Enabled",
    [0x06] = "Reset Sensor",
}

-- port capability flags used by Port Information (0x43) messages
local port_capabilities = {
    [0x01] = "Output",
    [0x02] = "Input",
    [0x04] = "Logical Combinable",
    [0x08] = "Logical Synchronizable",
}

-- mapping flags used by the MAPPING mode information type
local mode_mapping_flags = {
    [0x80] = "Supports NULL value",
    [0x40] = "Supports Functional Mapping 2.0+",
    [0x10] = "ABS (Absolute)",
    [0x08] = "REL (Relative)",
    [0x04] = "DIS (Discrete)",
}

-- dataset types used by the VALUE FORMAT mode information type
local mode_dataset_types = {
    [0x00] = "8-bit",
    [0x01] = "16-bit",
    [0x02] = "32-bit",
    [0x03] = "FLOAT",
}

-- parses a 1-byte mode information type
function parse_mode_info_type(range, offset, subtree, field)
    local range = range:range(offset, 1)
    local value = range:le_uint()
    local tree = subtree:add_le(field, range, value)
    tree:append_text(" (" .. (mode_info_types[value] or "Unknown") .. ")")
end

-- parses a 1-byte bit field, appending the names of the flags that are set
function parse_flags(range, offset, subtree, field, map)
    local range = range:range(offset, 1)
    local value = range:le_uint()
    local tree = subtree:add_le(field, range, value)
    tree:append_text(" (" .. join_flags(value, map, " + ") .. ")")
end

-- Parses a Port Mode Information Request (0x22) message
function parse_port_mode_info_req(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)
    parse_uint8(range, 1, subtree, lwp3_proto.fields.port_mode)
    parse_mode_info_type(range, 2, subtree, lwp3_proto.fields.port_mode_info_type)
end

-- Parses a Port Input Format Setup (CombinedMode) (0x42) message
function parse_port_setup_combo(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)

    local sub_range = range:range(1, 1)
    local sub_value = sub_range:le_uint()
    local sub_tree = subtree:add_le(lwp3_proto.fields.port_combo_subcommand, sub_range, sub_value)
    sub_tree:append_text(" (" .. (combo_subcommands[sub_value] or "Unknown") .. ")")

    if sub_value == 0x01 then
        parse_uint8(range, 2, subtree, lwp3_proto.fields.port_combo_index)

        -- followed by one byte per mode/dataset entry, high nibble is the mode
        -- and low nibble is the dataset within that mode
        local offset = 3
        while offset < range:len() do
            local entry_range = range:range(offset, 1)
            local entry_value = entry_range:le_uint()
            local entry_tree = subtree:add_le(lwp3_proto.fields.port_combo_mode_dataset,
                entry_range, entry_value)
            entry_tree:append_text(" (mode " .. bit32.rshift(entry_value, 4) ..
                ", dataset " .. bit32.band(entry_value, 0x0f) .. ")")
            offset = offset + 1
        end
    end
end

-- Parses a Port Information (0x43) message
function parse_port_info(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)
    parse_port_info_type(range, 1, subtree, lwp3_proto.fields.port_info_type)

    local info_type = range:range(1, 1):le_uint()

    if info_type == 0x01 then
        parse_flags(range, 2, subtree, lwp3_proto.fields.port_capabilities, port_capabilities)
        parse_uint8(range, 3, subtree, lwp3_proto.fields.port_mode_count)
        parse_uint16(range, 4, subtree, lwp3_proto.fields.port_input_modes)
        parse_uint16(range, 6, subtree, lwp3_proto.fields.port_output_modes)
    elseif info_type == 0x02 then
        -- zero or more 16-bit bit masks, each one listing the modes that can be
        -- combined, terminated by the end of the message
        local offset = 2
        while offset + 1 < range:len() do
            parse_uint16(range, offset, subtree, lwp3_proto.fields.port_mode_combination)
            offset = offset + 2
        end
    end
end

-- Parses a Port Mode Information (0x44) message
function parse_port_mode_info(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)
    parse_uint8(range, 1, subtree, lwp3_proto.fields.port_mode)
    parse_mode_info_type(range, 2, subtree, lwp3_proto.fields.port_mode_info_type)

    local info_type = range:range(2, 1):le_uint()
    local payload = range:range(3)

    if info_type == 0x00 then
        parse_string(range, 3, subtree, lwp3_proto.fields.port_mode_name)
    elseif info_type == 0x04 then
        parse_string(range, 3, subtree, lwp3_proto.fields.port_mode_symbol)
    elseif info_type == 0x01 or info_type == 0x02 or info_type == 0x03 then
        -- RAW, PCT and SI are all a pair of 32-bit floats
        subtree:add_le(lwp3_proto.fields.port_mode_min, payload:range(0, 4),
            payload:range(0, 4):le_float())
        subtree:add_le(lwp3_proto.fields.port_mode_max, payload:range(4, 4),
            payload:range(4, 4):le_float())
    elseif info_type == 0x05 then
        parse_flags(range, 3, subtree, lwp3_proto.fields.port_mode_input_mapping,
            mode_mapping_flags)
        parse_flags(range, 4, subtree, lwp3_proto.fields.port_mode_output_mapping,
            mode_mapping_flags)
    elseif info_type == 0x07 then
        parse_uint8(range, 3, subtree, lwp3_proto.fields.port_mode_motor_bias)
    elseif info_type == 0x08 then
        subtree:add(lwp3_proto.fields.port_mode_capability_bits, payload)
    elseif info_type == 0x80 then
        parse_uint8(range, 3, subtree, lwp3_proto.fields.port_mode_datasets)

        local type_range = range:range(4, 1)
        local type_value = type_range:le_uint()
        local type_tree = subtree:add_le(lwp3_proto.fields.port_mode_dataset_type,
            type_range, type_value)
        type_tree:append_text(" (" .. (mode_dataset_types[type_value] or "Unknown") .. ")")

        parse_uint8(range, 5, subtree, lwp3_proto.fields.port_mode_figures)
        parse_uint8(range, 6, subtree, lwp3_proto.fields.port_mode_decimals)
    else
        local data_tree = subtree:add(lwp3_proto.fields.port_data, payload)
        data_tree:append_text(" (" .. payload:len() .. " bytes)")
    end
end

-- Parses a Port Value (CombinedMode) (0x46) message
function parse_port_val_combo(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)
    parse_uint16(range, 1, subtree, lwp3_proto.fields.port_combo_dataset_bitmask)

    -- TODO: The interpretation of this data depends on the combination that was
    -- set up by a previous Port Input Format Setup (CombinedMode) message.
    local data_range = range(3)
    local data_tree = subtree:add(lwp3_proto.fields.port_data, data_range)
    data_tree:append_text(" (" .. data_range:len() .. " bytes)")
end

-- Parses a Port Input Format (CombinedMode) (0x48) message
function parse_port_fmt_combo(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)

    -- high bit says whether multi-update is enabled, low nibble is the index of
    -- the combination that is in use
    local ctrl_range = range:range(1, 1)
    local ctrl_value = ctrl_range:le_uint()
    subtree:add_le(lwp3_proto.fields.port_combo_multi_update, ctrl_range,
        bit32.rshift(ctrl_value, 7))
    subtree:add_le(lwp3_proto.fields.port_combo_index, ctrl_range,
        bit32.band(ctrl_value, 0x0f))

    parse_uint16(range, 2, subtree, lwp3_proto.fields.port_combo_dataset_bitmask)
end

-- Parses a Virtual Port Setup (0x61) message
function parse_virt_port_setup(range, subtree)
    local cmd_range = range:range(0, 1)
    local cmd_value = cmd_range:le_uint()
    local cmd_tree = subtree:add_le(lwp3_proto.fields.virt_port_command, cmd_range, cmd_value)

    local commands = {
        [0x00] = "Disconnected",
        [0x01] = "Connected",
    }
    cmd_tree:append_text(" (" .. (commands[cmd_value] or "Unknown") .. ")")

    if cmd_value == 0x00 then
        parse_port_id(range, 1, subtree, lwp3_proto.fields.port_id)
    elseif cmd_value == 0x01 then
        parse_port_id(range, 1, subtree, lwp3_proto.fields.hub_io_port_id_a)
        parse_port_id(range, 2, subtree, lwp3_proto.fields.hub_io_port_id_b)
    end
end

-- Parses a Port Output Command (0x81) message
function parse_port_out_cmd(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)

    -- startup and completion
    local sc_range = range:range(1, 1)
    local sc_value = sc_range:le_uint()
    local sc_tree = subtree:add_le(lwp3_proto.fields.port_startup_and_completion, sc_range, sc_value)

    -- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#st-comp
    local startup = {
        [0x0] = "Buffer if necessary",
        [0x1] = "Execute immediately",
    }
    local completion = {
        [0x0] = "No action",
        [0x1] = "Command feedback",
    }

    sc_tree:append_text(" (Startup: " .. startup[bit32.rshift(sc_value, 4)] .. ", Completion: " .. completion[bit32.band(sc_value, 0xf)] .. ")")

    -- subcommand
    local subcommand_range = range:range(2, 1)
    local subcommand_value = subcommand_range:le_uint()
    local subcommand_tree = subtree:add_le(lwp3_proto.fields.port_output_subcommand, subcommand_range, subcommand_value)

    local subcommand = {
        [0x01] = "StartPower(Power)",
        [0x02] = "StartPower(Power1, Power2)",
        [0x05] = "SetAccTime (Time, ProfileNo)",
        [0x06] = "SetDecTime (Time, ProfileNo)",
        [0x07] = "StartSpeed (Speed, MaxPower, UseProfile)",
        [0x08] = "StartSpeed (Speed1, Speed2, MaxPower, UseProfile)",
        [0x09] = "StartSpeedForTime (Time, Speed, MaxPower, EndState, UseProfile)",
        [0x0A] = "StartSpeedForTime (Time, Speed, MaxPower, EndState, UseProfile)",
        [0x0B] = "StartSpeedForDegrees(Degrees, Speed, MaxPower, EndState, UseProfile)",
        [0x0C] = "StartSpeedForDegrees(Degrees, SpeedL, SpeedR, MaxPower, EndState, UseProfile)",
        [0x0D] = "GotoAbsolutePosition(AbsPos, Speed, MaxPower, EndState, UseProfile)",
        [0x0E] = "GotoAbsolutePosition(AbsPos1, AbsPos2, Speed, MaxPower, EndState, UseProfile)",
        [0x14] = "PresetEncoder(LeftPosition, RightPosition)",
        [0x15] = "InvertMotorDirection(Direction)",
        [0x50] = "WriteDirect(Byte[0],Byte[0 + n])",
        [0x51] = "WriteDirectModeData()",
        [0x52] = "SetSpeedPIDs(Pvalue, Ivalue, Dvalue)",
        [0x53] = "SetPositionPIDs(Pvalue, Ivalue, Dvalue)",
        [0x54] = "StallEnableDisable(PortID, State)",
    }

    subcommand_tree:append_text(" (" .. (subcommand[subcommand_value] or "Unknown") .. ")")
    
    -- payload
    if subcommand_value == 0x51 then
        -- https://lego.github.io/lego-ble-wireless-protocol-docs/6-Appendix.html#encoding-of-writedirectmodedata-0x81-0x51
        parse_uint8(range, 3, subtree, lwp3_proto.fields.port_mode)
        local payload_range = range(4)
        local payload_tree = subtree:add(lwp3_proto.fields.port_payload, payload_range)
        payload_tree:append_text(" (" .. payload_range:len() .. " bytes)")
    else
        -- TODO: The payload could be interpreted further based on the subcommand.
        local payload_range = range(3)
        local payload_tree = subtree:add(lwp3_proto.fields.port_payload, payload_range)
        payload_tree:append_text(" (" .. payload_range:len() .. " bytes)")
    end
end

-- Port Output Command Feedback (0x82) message
function parse_port_out_cmd_feedback(range, subtree)
    parse_port_id(range, 0, subtree, lwp3_proto.fields.port_id)
    parse_port_feedback(range, 1, subtree, lwp3_proto.fields.port_feedback)

    -- additional ports are optional

    if range:len() > 2 then
        parse_port_id(range, 2, subtree, lwp3_proto.fields.port_id)
        parse_port_feedback(range, 3, subtree, lwp3_proto.fields.port_feedback)
    end

    if range:len() > 4 then
        parse_port_id(range, 4, subtree, lwp3_proto.fields.port_id)
        parse_port_feedback(range, 5, subtree, lwp3_proto.fields.port_feedback)
    end
end

-- Initiate BTC discoverable (0x19) message
function parse_btc_discoverable(range, subtree)
    local time_range = range:range(0, 4)
    local tree = subtree:add_le(lwp3_proto.fields.btc_discoverable_time, time_range, time_range:le_int())
    if time_range:le_int() == 0 then
        tree:append_text(" (disable)")
    end
end

---- message types: table of possible message types and subcommands ----

-- https://lego.github.io/lego-ble-wireless-protocol-docs/3-GATT.html#message-types
msg_types = {
    [0x01] = {
        name = "Hub Property",
        parse_msg = parse_hub_prop,
    },
    [0x02] = {
        name = "Hub Actions",
        parse_msg = parse_hub_action,
    },
    [0x03] = {
        name = "Hub Alerts",
        parse_msg = parse_hub_alert,
    },
    [0x04] = {
        name = "Hub Attached I/O",
        parse_msg = parse_hub_attached_io,
    },
    [0x05] = {
        name = "Generic Error Messages",
        parse_msg = parse_error,
    },
    [0x08] = {
        name = "H/W Network Commands",
        parse_msg = parse_hw_network_cmd,
    },
    [0x10] = {
        name = "F/W Update - Go Into Boot Mode",
        parse_msg = parse_fw_boot_mode,
    },
    [0x11] = {
        name = "F/W Update Lock memory",
        parse_msg = parse_fw_lock_mem,
    },
    [0x12] = {
        name = "F/W Update Lock Status Request",
        parse_msg = parse_fw_lock_stat_req,
    },
    [0x13] = {
        name = "F/W Lock Status",
        parse_msg = parse_fw_lock_stat,
    },
    [0x18] = {
        name = "HUB Command",
    },
    [0x19] = {
        name = "Initiate BTC Discoverable",
        parse_msg = parse_btc_discoverable,
    },
    [0x1A] = {
        name = "Initiate BLE Advertising",
    },
    [0x21] = {
        name = "Port Information Request",
        parse_msg = parse_port_info_req,
    },
    [0x22] = {
        name = "Port Mode Information Request",
        parse_msg = parse_port_mode_info_req,
    },
    [0x41] = {
        name = "Port Input Format Setup (Single)",
        parse_msg = parse_port_setup_single,
    },
    [0x42] = {
        name = "Port Input Format Setup (CombinedMode)",
        parse_msg = parse_port_setup_combo,
    },
    [0x43] = {
        name = "Port Information",
        parse_msg = parse_port_info,
    },
    [0x44] = {
        name = "Port Mode Information",
        parse_msg = parse_port_mode_info,
    },
    [0x45] = {
        name = "Port Value (Single)",
        parse_msg = parse_port_val_single,
    },
    [0x46] = {
        name = "Port Value (CombinedMode)",
        parse_msg = parse_port_val_combo,
    },
    [0x47] = {
        name = "Port Input Format (Single)",
        parse_msg = parse_port_fmt_single,
    },
    [0x48] = {
        name = "Port Input Format (CombinedMode)",
        parse_msg = parse_port_fmt_combo,
    },
    [0x61] = {
        name = "Virtual Port Setup",
        parse_msg = parse_virt_port_setup,
    },
    [0x81] = {
        name = "Port Output Command",
        parse_msg = parse_port_out_cmd,
    },
    [0x82] = {
        name = "Port Output Command Feedback",
        parse_msg = parse_port_out_cmd_feedback,
    },
}


---- Dissector: the entry point for the dissector ----

function lwp3_proto.dissector(buffer, pinfo, tree)
    if buffer:len() == 0 then
        return
    end

    pinfo.cols.protocol = lwp3_proto.name
    -- TODO: could also set pinfo.cols.info

    local subtree = tree:add(lwp3_proto, buffer())

    -- message length can be 8 or 16 bits
    local msg_len_range = buffer(0, 1)
    local msg_len = msg_len_range:le_uint()
    local offset = 1
    if bit32.band(msg_len, 0x80) ~= 0 then
        local extra = buffer(1, 1):le_uint()
        msg_len = bit32.band(msg_len, 0x7f) + extra * 128
        msg_len_range = buffer(0, 2)
        offset = 2
    end
    subtree:add_le(lwp3_proto.fields.msg_len, msg_len_range, msg_len)

    local hub_id_range = buffer(offset, 1)
    local hub_id = hub_id_range:le_uint()
    local hub_id_tree = subtree:add_le(lwp3_proto.fields.hub_id, hub_id_range, hub_id)

    local msg_type_range = buffer(offset + 1, 1)
    local msg_type = msg_type_range:le_uint()
    local msg_tree = subtree:add_le(lwp3_proto.fields.msg_type, msg_type_range, msg_type)
    local msg_info = msg_types[msg_type]
    msg_tree:append_text(" (" .. (msg_info and msg_info.name or "Unknown") .. ")")

    if msg_info and msg_info.parse_msg then
        msg_info.parse_msg(buffer(offset + 2), subtree)
    elseif buffer:len() > offset + 2 then
        -- no parser for this message type yet, just show the remaining bytes
        local data_range = buffer(offset + 2)
        local data_tree = subtree:add(lwp3_proto.fields.port_data, data_range)
        data_tree:append_text(" (" .. data_range:len() .. " bytes)")
    end
end

bluetooth_table = DissectorTable.get("bluetooth.uuid")
-- LWP3 Hub characteristic UUID
bluetooth_table:add("00001624-1212-efde-1623-785feabcd123", lwp3_proto)

-- some times the UUID is cached so Wireshark doesn't pick it up so we need to
-- add an entry for GATT handles as well
bluetooth_gatt_table = DissectorTable.get("btatt.handle")
bluetooth_gatt_table:add(0x0012, lwp3_proto)
