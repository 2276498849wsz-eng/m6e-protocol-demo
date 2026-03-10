from __future__ import annotations

import json
from typing import Any


CRC_TABLE = [
    0x0000,
    0x1021,
    0x2042,
    0x3063,
    0x4084,
    0x50A5,
    0x60C6,
    0x70E7,
    0x8108,
    0x9129,
    0xA14A,
    0xB16B,
    0xC18C,
    0xD1AD,
    0xE1CE,
    0xF1EF,
]


def crc16(data: bytes) -> int:
    crc = 0xFFFF
    for value in data:
        crc = (((crc << 4) | (value >> 4)) ^ CRC_TABLE[(crc >> 12) & 0x0F]) & 0xFFFF
        crc = (((crc << 4) | (value & 0x0F)) ^ CRC_TABLE[(crc >> 12) & 0x0F]) & 0xFFFF
    return crc & 0xFFFF


def hex_to_bytes(hex_text: str) -> bytes:
    cleaned = hex_text.replace(" ", "").replace("\n", "")
    return bytes.fromhex(cleaned)


def bytes_to_hex(data: bytes) -> str:
    return " ".join(f"{value:02X}" for value in data)


def build_command(cmd: int, payload: bytes = b"") -> bytes:
    body = bytes([len(payload), cmd]) + payload
    crc = crc16(body)
    return bytes([0xFF]) + body + crc.to_bytes(2, "big")


def print_section(title: str) -> None:
    print(f"\n=== {title} ===")


def print_command(name: str, data: bytes) -> None:
    print(f"{name:<18} {bytes_to_hex(data)}")


def print_serial_log(direction: str, label: str, data: bytes) -> None:
    print(f"[{direction}] {label:<16} {bytes_to_hex(data)}")


def demo_init_flow() -> None:
    print_section("初始化流程")
    set_region = build_command(0x97, bytes([0x06]))
    set_protocol = build_command(0x93, bytes.fromhex("00 05"))
    set_antenna = build_command(0x91, bytes.fromhex("02 01 01"))

    print_command("设置频段", set_region)
    print_command("设置协议", set_protocol)
    print_command("设置天线", set_antenna)


def demo_single_read_flow() -> None:
    print_section("单次读卡流程")
    clear_buffer = build_command(0x2A)
    search_tags = build_command(0x22, bytes.fromhex("00 00 13 01 F4"))
    read_buffer = build_command(0x29, bytes.fromhex("01 FF 00"))

    print_command("清空缓存", clear_buffer)
    print_command("检索标签", search_tags)
    print_command("读取缓存", read_buffer)


def demo_continuous_read_flow() -> None:
    print_section("连续读卡流程")
    disable_filter = build_command(0x9A, bytes.fromhex("01 0C 00"))
    start_read = build_command(0x2F, bytes.fromhex("00 00 01 22 00 00 05 07 22 10 00 1B 03 E8 01 FF"))
    stop_read = build_command(0x2F, bytes.fromhex("00 00 02"))

    print_command("关闭过滤", disable_filter)
    print_command("开始读卡", start_read)
    print_command("停止读卡", stop_read)


def parse_22_response(frame: bytes) -> dict[str, int]:
    if frame[0] != 0xFF or frame[2] != 0x22:
        raise ValueError("Not a 22H response")

    data_len = frame[1]
    status = int.from_bytes(frame[3:5], "big")
    option = frame[5]
    search_flag = int.from_bytes(frame[6:8], "big")
    count = int.from_bytes(frame[8:12], "big")
    payload_end = 3 + 2 + data_len
    payload = frame[1:payload_end]
    recv_crc = int.from_bytes(frame[payload_end:payload_end + 2], "big")

    return {
        "status": status,
        "option": option,
        "search_flag": search_flag,
        "count": count,
        "crc_ok": int(crc16(payload) == recv_crc),
    }


def parse_29_response(frame: bytes) -> dict[str, Any]:
    if frame[0] != 0xFF or frame[2] != 0x29:
        raise ValueError("Not a 29H response")

    data_len = frame[1]
    payload_end = 3 + 2 + data_len
    payload = frame[1:payload_end]
    recv_crc = int.from_bytes(frame[payload_end:payload_end + 2], "big")

    status = int.from_bytes(frame[3:5], "big")
    metadata_flags = int.from_bytes(frame[5:7], "big")
    option = frame[7]
    tag_count = frame[8]
    read_count = frame[9]
    rssi = frame[10] - 256 if frame[10] > 127 else frame[10]
    antenna_id = frame[11]
    frequency = int.from_bytes(frame[12:15], "big")
    timestamp = int.from_bytes(frame[15:19], "big")
    phase = int.from_bytes(frame[19:21], "big")
    protocol = frame[21]
    embedded_len = int.from_bytes(frame[22:24], "big")
    offset = 24 + embedded_len
    gpio = frame[offset]
    epc_bits = int.from_bytes(frame[offset + 1:offset + 3], "big")
    pc = int.from_bytes(frame[offset + 3:offset + 5], "big")
    epc_total_bytes = epc_bits // 8
    epc_data_len = max(epc_total_bytes - 4, 0)
    epc_start = offset + 5
    epc_end = epc_start + epc_data_len
    epc = frame[epc_start:epc_end]

    return {
        "status": status,
        "metadata_flags": metadata_flags,
        "option": option,
        "tag_count": tag_count,
        "read_count": read_count,
        "rssi": rssi,
        "antenna_id": antenna_id,
        "frequency": frequency,
        "timestamp": timestamp,
        "phase": phase,
        "protocol": protocol,
        "gpio": gpio,
        "epc_bits": epc_bits,
        "pc": pc,
        "epc": bytes_to_hex(epc),
        "crc_ok": int(crc16(payload) == recv_crc),
    }


def demo_response_parsing() -> None:
    print_section("响应解析")

    sample_22 = hex_to_bytes("FF 07 22 00 00 00 00 13 00 00 00 01 8B 58")
    parsed_22 = parse_22_response(sample_22)
    print("22H 响应:")
    print(f"  状态码      : 0x{parsed_22['status']:04X}")
    print(f"  搜索标志    : 0x{parsed_22['search_flag']:04X}")
    print(f"  标签数量    : {parsed_22['count']}")
    print(f"  CRC 正确    : {bool(parsed_22['crc_ok'])}")

    sample_29 = hex_to_bytes(
        "FF 26 29 00 00 01 FF 00 01 0F DF 11 0E 14 01 00 00 00 09 00 AE 05 00 00 "
        "00 00 80 30 00 11 22 33 44 55 66 77 88 99 AA BB CC 45 64 2F 00"
    )
    parsed_29 = parse_29_response(sample_29)
    print("29H 响应:")
    print(f"  状态码      : 0x{parsed_29['status']:04X}")
    print(f"  标签数量    : {parsed_29['tag_count']}")
    print(f"  读取次数    : {parsed_29['read_count']}")
    print(f"  RSSI        : {parsed_29['rssi']}")
    print(f"  天线号      : {parsed_29['antenna_id']}")
    print(f"  频点        : {parsed_29['frequency']}")
    print(f"  时间戳      : {parsed_29['timestamp']}")
    print(f"  协议        : 0x{parsed_29['protocol']:02X}")
    print(f"  EPC 位数    : {parsed_29['epc_bits']}")
    print(f"  EPC         : {parsed_29['epc']}")
    print(f"  CRC 正确    : {bool(parsed_29['crc_ok'])}")


def deduplicate_tags(tags: list[dict[str, Any]], window_ms: int = 3000) -> list[dict[str, Any]]:
    latest_by_epc: dict[str, dict[str, Any]] = {}
    output: list[dict[str, Any]] = []

    for tag in tags:
        epc = str(tag["epc"])
        timestamp = int(tag["timestamp"])
        previous = latest_by_epc.get(epc)
        if previous is None:
            latest_by_epc[epc] = tag
            output.append(tag)
            continue

        delta = timestamp - int(previous["timestamp"])
        if delta >= window_ms:
            latest_by_epc[epc] = tag
            output.append(tag)

    return output


def build_http_payload(tags: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "deviceId": "core-board-demo-001",
        "readerModel": "M6e",
        "uploadMode": "deduplicated",
        "tagCount": len(tags),
        "tags": [
            {
                "epc": tag["epc"],
                "rssi": tag["rssi"],
                "antennaId": tag["antenna_id"],
                "timestamp": tag["timestamp"],
                "protocol": f"0x{int(tag['protocol']):02X}",
            }
            for tag in tags
        ],
    }


def demo_edge_processing() -> None:
    print_section("边缘侧处理模拟")

    raw_tags = [
        {"epc": "11 22 33 44 55 66 77 88 99 AA BB CC", "rssi": -33, "antenna_id": 1, "timestamp": 1000, "protocol": 0x05},
        {"epc": "11 22 33 44 55 66 77 88 99 AA BB CC", "rssi": -31, "antenna_id": 1, "timestamp": 1800, "protocol": 0x05},
        {"epc": "AA BB CC DD EE FF 00 11 22 33 44 55", "rssi": -40, "antenna_id": 2, "timestamp": 2200, "protocol": 0x05},
        {"epc": "11 22 33 44 55 66 77 88 99 AA BB CC", "rssi": -29, "antenna_id": 1, "timestamp": 4500, "protocol": 0x05},
    ]

    filtered_tags = deduplicate_tags(raw_tags, window_ms=3000)
    payload = build_http_payload(filtered_tags)

    print(f"原始标签上报数   : {len(raw_tags)}")
    print(f"3秒去重后数量    : {len(filtered_tags)}")
    print("保留的 EPC 顺序:")
    for tag in filtered_tags:
        print(f"  ts={tag['timestamp']:<4} ant={tag['antenna_id']} rssi={tag['rssi']:<3} epc={tag['epc']}")

    print("HTTP JSON 载荷:")
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def demo_serial_session() -> None:
    print_section("串口会话模拟")

    tx_get_program = build_command(0x0C)
    rx_get_program = hex_to_bytes("FF 01 0C 00 00 32 63 63")

    tx_set_region = build_command(0x97, bytes([0x06]))
    rx_set_region = hex_to_bytes("FF 00 97 00 00 77 9E")

    tx_set_protocol = build_command(0x93, bytes.fromhex("00 05"))
    rx_set_protocol = hex_to_bytes("FF 00 93 00 00 37 1A")

    tx_set_antenna = build_command(0x91, bytes.fromhex("02 01 01"))
    rx_set_antenna = hex_to_bytes("FF 00 91 00 00 17 58")

    tx_clear_buffer = build_command(0x2A)
    rx_clear_buffer = hex_to_bytes("FF 00 2A 00 00 01 E8")

    tx_search_tags = build_command(0x22, bytes.fromhex("00 00 13 01 F4"))
    rx_search_tags = hex_to_bytes("FF 07 22 00 00 00 00 13 00 00 00 01 8B 58")

    tx_read_buffer = build_command(0x29, bytes.fromhex("01 FF 00"))
    rx_read_buffer = hex_to_bytes(
        "FF 26 29 00 00 01 FF 00 01 0F DF 11 0E 14 01 00 00 00 09 00 AE 05 00 00 "
        "00 00 80 30 00 11 22 33 44 55 66 77 88 99 AA BB CC 45 64 2F 00"
    )

    steps = [
        ("TX", "获取程序", tx_get_program),
        ("RX", "获取程序", rx_get_program),
        ("TX", "设置频段", tx_set_region),
        ("RX", "设置频段", rx_set_region),
        ("TX", "设置协议", tx_set_protocol),
        ("RX", "设置协议", rx_set_protocol),
        ("TX", "设置天线", tx_set_antenna),
        ("RX", "设置天线", rx_set_antenna),
        ("TX", "清空缓存", tx_clear_buffer),
        ("RX", "清空缓存", rx_clear_buffer),
        ("TX", "检索标签", tx_search_tags),
        ("RX", "检索标签", rx_search_tags),
        ("TX", "读取缓存", tx_read_buffer),
        ("RX", "读取缓存", rx_read_buffer),
    ]

    for direction, label, data in steps:
        print_serial_log(direction, label, data)

    parsed = parse_29_response(rx_read_buffer)
    print("解码后的标签摘要:")
    print(f"  EPC         : {parsed['epc']}")
    print(f"  RSSI        : {parsed['rssi']}")
    print(f"  天线号      : {parsed['antenna_id']}")
    print(f"  时间戳      : {parsed['timestamp']}")
    print(f"  CRC 正确    : {bool(parsed['crc_ok'])}")


def main() -> None:
    print("M6e 协议演示")

    demo_init_flow()
    demo_single_read_flow()
    demo_continuous_read_flow()
    demo_response_parsing()
    demo_serial_session()
    demo_edge_processing()


if __name__ == "__main__":
    main()
