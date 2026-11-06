from fwpro.database.models import Device, DeviceObservation
from fwpro.devices.discovery import Observation, ingest


def types(events):
    return [e.type for e in events]


def test_new_device_is_unknown(session_factory):
    with session_factory() as s:
        events = ingest(s, [Observation("192.168.10.50", "AA-BB-CC-00-00-50", "lan.10")])
        d = s.query(Device).one()
        assert d.status == "unknown" and d.last_ip == "192.168.10.50" and d.ip is None
        assert types(events) == ["device.unknown"]
        assert ingest(s, [Observation("192.168.10.50", "aa:bb:cc:00:00:50")]) == []  # seen again: quiet


def test_ip_change_of_reserved_device(session_factory):
    with session_factory() as s:
        s.add(Device(mac="aa:bb:cc:00:00:01", ip="192.168.10.21", last_ip="192.168.10.21", status="authorized"))
        s.flush()
        events = ingest(s, [Observation("192.168.10.99", "aa:bb:cc:00:00:01")])
        assert types(events) == ["device.ip_changed"]
        assert s.query(DeviceObservation).one().kind == "ip_changed"
        assert ingest(s, [Observation("192.168.10.99", "aa:bb:cc:00:00:01")]) == []  # reported once


def test_spoofing_of_authorized_ip(session_factory):
    with session_factory() as s:
        s.add(Device(mac="aa:bb:cc:00:00:01", ip="192.168.10.21", status="authorized", hostname="PC-VENTAS-01"))
        s.flush()
        events = ingest(s, [Observation("192.168.10.21", "de:ad:be:ef:00:01")])
        assert types(events) == ["device.unknown", "device.spoofing_suspected"]
        assert events[1].severity == "high"


def test_conflict_with_non_authorized_holder(session_factory):
    with session_factory() as s:
        s.add(Device(mac="aa:bb:cc:00:00:01", ip="192.168.10.21", status="unknown"))
        s.flush()
        events = ingest(s, [Observation("192.168.10.21", "de:ad:be:ef:00:01")])
        assert "device.ip_conflict" in types(events)


def test_mac_with_multiple_ips(session_factory):
    with session_factory() as s:
        events = ingest(s, [Observation("192.168.10.1", "aa:bb:cc:00:00:07"), Observation("192.168.10.2", "aa:bb:cc:00:00:07")])
        assert types(events) == ["device.unknown", "device.mac_multiple_ips"]
        assert s.query(Device).count() == 1
