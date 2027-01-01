import base64
import hashlib
import pathlib
import shutil
import struct
import tempfile
import time
import urllib.parse
import zipfile
from typing import Callable, Dict, List, Optional
from PIL import Image

from .adb_tools import (
    adb_connect,
    adb_devices,
    adb_push_with_progress,
    adb_shell,
    probe_device,
    root_shell,
    run,
    run_bootenv_cve,
)


class ToolkitConfig:
    def __init__(self, root_dir: pathlib.Path):
        self.root_dir = root_dir
        self.assets_dir = root_dir / "assets"
        self.backups_dir = root_dir / "backups"
        self.work_dir = root_dir / "work"
        self.ota_dir = root_dir / "ota"
        self.bootenv_jar = self.assets_dir / "bootenv.jar"
        self.rootshell_jar = self.assets_dir / "rootshell2.jar"
        self.magisk_apk = self.assets_dir / "Magisk.apk"
        self.bootup_bmp = self.assets_dir / "bootup.bmp"
        for d in (self.backups_dir, self.work_dir, self.ota_dir):
            d.mkdir(parents=True, exist_ok=True)


def _md5_file(path: pathlib.Path) -> str:
    h = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _backup_key(info: dict) -> str:
    model = str(info.get("MODEL", "STB")).replace(" ", "_")
    sn = str(info.get("SERIAL", "UNKNOWN")).replace(" ", "_")
    disp = str(info.get("DISPLAY_ID", "")).replace(" ", "_").replace("/", "_")
    return f"{model}_{sn}_{disp}".strip("_")


def _wait_device(serial: str, log: Callable[[str], None], timeout_s: int = 120) -> str:
    deadline = time.time() + timeout_s
    warned_unauth = False
    while time.time() < deadline:
        if ":" in serial:
            adb_connect(serial)
        rc, out, _ = run(["adb", "-s", serial, "get-state"], timeout=8)
        if rc == 0 and out.strip() == "device":
            rc2, boot_ok, _ = adb_shell(serial, "getprop sys.boot_completed", timeout=8)
            if rc2 == 0 and boot_ok.strip() == "1":
                return "device"
        else:
            for d in adb_devices():
                if d["serial"] == serial and d["state"] == "unauthorized":
                    if not warned_unauth:
                        warned_unauth = True
                        log("RSA auth active: click 'Allow USB debugging' on the TV screen...")
                    break
        time.sleep(3)
    for d in adb_devices():
        if d["serial"] == serial and d["state"] == "unauthorized":
            return "unauthorized"
    return "timeout"


def _ensure_root_available(cfg: ToolkitConfig, serial: str, info: dict, log: Callable[[str], None]) -> None:
    if info.get("is_root_adb") or info.get("SU_OK") == "0":
        return
    if info.get("ROOTSHELL") != "1":
        if not cfg.rootshell_jar.exists():
            raise RuntimeError(f"Missing {cfg.rootshell_jar}")
        log("Pushing rootshell2.jar for uid=0 backup/flash access...")
        rc, out, err = run(["adb", "-s", serial, "push", str(cfg.rootshell_jar), "/data/local/tmp/rootshell2.jar"], timeout=20)
        if rc != 0:
            raise RuntimeError(f"Failed to push rootshell2.jar: {err or out}")


def _boot_part_name(info: dict) -> str:
    slot = str(info.get("SLOT", "") or "")
    return f"boot{slot}"


def _dismiss_fti(serial: str, log: Callable[[str], None]) -> None:
    cmd = (
        "settings put global device_provisioned 1 2>/dev/null || true; "
        "settings put secure user_setup_complete 1 2>/dev/null || true; "
        "pm disable-user --user 0 com.jiostb.fti 2>/dev/null || true; "
        "pm disable-user --user 0 com.jio.universalsetup 2>/dev/null || true; "
        "am force-stop com.jiostb.fti 2>/dev/null || true; "
        "am force-stop com.jio.universalsetup 2>/dev/null || true"
    )
    rc, _, _ = root_shell(serial, cmd, timeout=20)
    if rc != 0:
        adb_shell(serial, cmd, timeout=20)
    log("Disabled/dismissed Jio FTI setup screens if present.")


def stage1_unlock_and_permissive(cfg: ToolkitConfig, serial: str, force_asb: bool, log: Callable[[str], None]) -> dict:
    info = probe_device(serial)
    if not info.get("ok"):
        raise RuntimeError(f"Device {serial} not reachable over ADB.")

    asb = str(info.get("ASB", ""))
    if asb >= "2024-06-01" and not force_asb:
        raise RuntimeError(f"ASB {asb} >= 2024-06-01 (CVE-2024-31317 likely patched). Enable override if needed.")

    if info.get("unlocked") and info.get("permissive"):
        log("Step 1: Bootloader already unlocked (orange) and SELinux already Permissive.")
        _dismiss_fti(serial, log)
        return {"status": "already_ready", "info": probe_device(serial)}

    was_locked = not info.get("unlocked")
    cmds = []
    if was_locked:
        cmds.append("set lock 10100000")
    cmds.append("set EnableSelinux permissive")
    cmds.append("set otg_device 1")

    ok, msg = run_bootenv_cve(serial, cfg.bootenv_jar, cmds, log_fn=log)
    if not ok:
        raise RuntimeError(f"Step 1 BootEnv failed: {msg}")
    log(f"BootEnv output: {msg}")
    log("Rebooting STB to apply BootEnv (Unlock + Permissive + OTG)...")
    run(["adb", "-s", serial, "reboot"], timeout=15)
    time.sleep(15)
    wait_state = _wait_device(serial, log, timeout_s=90)
    if wait_state == "unauthorized":
        msg_ua = (
            "Step 1 reboot finished, but ADB authorization was lost (normal after unlock). "
            "Click 'Allow USB debugging' on the TV screen, then click Re-Probe (Step 2) and continue to Step 3 (Backup Stock Boot)."
        )
        log(msg_ua)
        return {"status": "needs_adb_reauth", "message": msg_ua}
    if wait_state != "device":
        msg_to = (
            "Step 1 reboot sent, and ADB did not come back automatically (normal after bootloader unlock). "
            "Step 2: Re-run MicroACS to unlock ADB again, click Re-Probe to verify unlocked bootloader, then run Step 3 (Backup Stock Boot)."
        )
        log(msg_to)
        return {"status": "needs_adb_unlock", "message": msg_to}
    after = probe_device(serial)
    if not after.get("unlocked"):
        raise RuntimeError(f"Bootloader is still locked ({after.get('VBOOT')}) after reboot.")
    if not after.get("permissive") and was_locked:
        log("Bootloader unlocked, but SELinux is still Enforcing after unlock reboot. Applying Permissive + OTG in a second pass...")
        ok2, msg2 = run_bootenv_cve(
            serial,
            cfg.bootenv_jar,
            ["set EnableSelinux permissive", "set otg_device 1"],
            log_fn=log,
        )
        if not ok2:
            raise RuntimeError(f"Step 1 second-pass BootEnv failed: {msg2}")
        log(f"BootEnv (pass 2) output: {msg2}")
        log("Rebooting STB to apply Permissive + OTG...")
        run(["adb", "-s", serial, "reboot"], timeout=15)
        time.sleep(15)
        wait_state2 = _wait_device(serial, log, timeout_s=90)
        if wait_state2 == "unauthorized":
            msg_ua = (
                "Step 1 pass 2 reboot finished, but ADB authorization was lost. "
                "Click 'Allow USB debugging' on the TV screen, then click Re-Probe (Step 2)."
            )
            log(msg_ua)
            return {"status": "needs_adb_reauth", "message": msg_ua}
        if wait_state2 != "device":
            msg_to = (
                "Step 1 pass 2 reboot sent, and ADB did not come back automatically. "
                "Step 2: Re-run MicroACS to unlock ADB again, then click Re-Probe."
            )
            log(msg_to)
            return {"status": "needs_adb_unlock", "message": msg_to}
        after = probe_device(serial)
    if not after.get("permissive"):
        log("WARNING: SELinux is still Enforcing after reboot (U-Boot on this model/build ignores EnableSelinux=permissive). Proceeding with unlocked bootloader.")
    _dismiss_fti(serial, log)
    log(f"Step 1 complete: unlocked={after.get('unlocked')}, SELinux={after.get('SELINUX')}, UDC={after.get('UDC')}")
    return {"status": "ok", "info": probe_device(serial)}


def stage2_backup_boot(cfg: ToolkitConfig, serial: str, log: Callable[[str], None]) -> dict:
    info = probe_device(serial)
    if not info.get("ok"):
        raise RuntimeError(f"Device {serial} not reachable.")
    if not info.get("unlocked"):
        raise RuntimeError("SAFETY BLOCK: Bootloader must be unlocked (orange) before backing up/patching boot.")
    if not info.get("permissive"):
        log("WARNING: SELinux is Enforcing; attempting Step 3 backup via RootShell2/su anyway...")

    _ensure_root_available(cfg, serial, info, log)
    part = _boot_part_name(info)
    bak_dir = cfg.backups_dir / _backup_key(info)
    bak_dir.mkdir(parents=True, exist_ok=True)
    dst = bak_dir / f"{part}.img"
    if dst.exists() and dst.read_bytes()[:8] == b"ANDROID!":
        md5 = _md5_file(dst)
        _dismiss_fti(serial, log)
        log(f"Step 3 backup already exists (preserved): {dst.name} ({dst.stat().st_size} bytes, md5={md5})")
        return {"status": "ok", "backup_path": str(dst), "md5": md5, "part": part}
    if info.get("has_magisk"):
        raise RuntimeError("SAFETY BLOCK: Magisk is already active and no pre-Magisk stock backup exists. Cannot treat rooted boot as stock.")

    log(f"Backing up strictly {part} to {dst} ...")
    dump_cmd = (
        f"BLK=/dev/block/by-name/{part}; "
        f"[ -e \"$BLK\" ] || BLK=$(find /dev/block -name '{part}' 2>/dev/null | head -n 1); "
        f"[ -n \"$BLK\" ] && [ -e \"$BLK\" ] || {{ echo 'Block device {part} not found'; exit 1; }}; "
        f"dd if=\"$BLK\" of=/data/local/tmp/_{part}_bak.img bs=1048576 && "
        f"chmod 644 /data/local/tmp/_{part}_bak.img && "
        f"(cp /mnt/vendor/odm_ext/logo_files/bootup.bmp /data/local/tmp/_bootup_bak.bmp 2>/dev/null && chmod 644 /data/local/tmp/_bootup_bak.bmp || true) && "
        f"(LBLK=/dev/block/by-name/logo; [ -e \"$LBLK\" ] || LBLK=$(find /dev/block -name 'logo' 2>/dev/null | head -n 1); "
        f"[ -n \"$LBLK\" ] && [ -e \"$LBLK\" ] && dd if=\"$LBLK\" of=/data/local/tmp/_logo_bak.img bs=1048576 2>/dev/null && chmod 644 /data/local/tmp/_logo_bak.img || true) && "
        f"md5sum /data/local/tmp/_{part}_bak.img"
    )
    rc, out, err = root_shell(serial, dump_cmd, timeout=90)
    if rc != 0 or "not found" in (out + err).lower():
        if not info.get("permissive"):
            raise RuntimeError(
                f"SELinux=Enforcing blocked RootShell2 from reading {part}. "
                f"Place a stock {part}.img at {dst} to continue to Step 4 (fastbootd flash), "
                f"or use a firmware whose U-Boot honors EnableSelinux=permissive."
            )
        raise RuntimeError(f"{part} dump failed: {err or out}")
    log(out)

    rc_p, out_p, err_p = run(["adb", "-s", serial, "pull", f"/data/local/tmp/_{part}_bak.img", str(dst)], timeout=120)
    if not (bak_dir / "bootup.bmp").exists():
        run(["adb", "-s", serial, "pull", "/data/local/tmp/_bootup_bak.bmp", str(bak_dir / "bootup.bmp")], timeout=30)
    if not (bak_dir / "logo.img").exists():
        run(["adb", "-s", serial, "pull", "/data/local/tmp/_logo_bak.img", str(bak_dir / "logo.img")], timeout=60)
    root_shell(serial, f"rm -f /data/local/tmp/_{part}_bak.img /data/local/tmp/_bootup_bak.bmp /data/local/tmp/_logo_bak.img", timeout=10)
    if rc_p != 0 or not dst.exists():
        raise RuntimeError(f"Failed to pull {part}.img: {err_p or out_p}")

    head = dst.read_bytes()[:8]
    if head != b"ANDROID!":
        raise RuntimeError(f"Backup {dst.name} missing ANDROID! magic header ({head!r}).")

    md5 = _md5_file(dst)
    _dismiss_fti(serial, log)
    log(f"Step 3 backup verified: {dst.name} ({dst.stat().st_size} bytes, md5={md5})")
    return {"status": "ok", "backup_path": str(dst), "md5": md5, "part": part}


def _build_matching_bootup_bmp(stock_bmp: pathlib.Path, source_bmp: pathlib.Path, out_bmp: pathlib.Path) -> str:
    """Adapt custom bootup.bmp to match the exact resolution, bpp (16/24), and bitfields of the box's stock BMP."""
    stk = stock_bmp.read_bytes()
    if len(stk) < 54 or stk[:2] != b"BM":
        raise RuntimeError("Stock bootup.bmp is not a valid BMP.")
    _, boff, _, w, h, _, bpp, comp = struct.unpack_from("<I4xIIIIHHI", stk, 2)
    if w != 1920 or h != 1080 or bpp not in (16, 24):
        raise RuntimeError(f"Unsupported stock bootup.bmp format: {w}x{h} bpp={bpp}")
    im = Image.open(source_bmp).convert("RGB").transpose(Image.FLIP_TOP_BOTTOM)
    rgb = im.tobytes()
    if bpp == 24:
        pix = bytearray(len(rgb))
        pix[0::3] = rgb[2::3]
        pix[1::3] = rgb[1::3]
        pix[2::3] = rgb[0::3]
    else:
        import array, sys
        arr = array.array("H")
        if comp == 3:
            arr.fromlist([((rgb[i] >> 3) << 11) | ((rgb[i + 1] >> 2) << 5) | (rgb[i + 2] >> 3) for i in range(0, len(rgb), 3)])
        else:
            arr.fromlist([((rgb[i] >> 3) << 10) | ((rgb[i + 1] >> 3) << 5) | (rgb[i + 2] >> 3) for i in range(0, len(rgb), 3)])
        if sys.byteorder != "little":
            arr.byteswap()
        pix = arr.tobytes()
    out = bytearray(stk[:boff]) + pix + stk[boff + len(pix):]
    if len(out) != len(stk):
        raise RuntimeError(f"BMP size mismatch {len(out)} != {len(stk)}")
    out_bmp.write_bytes(out)
    return _md5_file(out_bmp)


def _patch_logo_partition(logo_in: pathlib.Path, bootup_bmp: pathlib.Path, logo_out: pathlib.Path) -> bool:
    import gzip, zlib
    src = logo_in.read_bytes()
    if len(src) < 64 or src[8:16] != b"AML_RES!":
        return False
    _, _, _, _, item_num, align_sz = struct.unpack_from("<II8sIII", src, 0)
    bmp = bootup_bmp.read_bytes()
    items = []
    updated = False
    for i in range(item_num):
        off = 64 + i * 64
        u = list(struct.unpack_from("<8I32s", src, off))
        name = u[8].rstrip(b"\x00")
        payload = src[u[3] : u[3] + u[2]]
        if name == b"bootup":
            payload = gzip.compress(bmp, compresslevel=9, mtime=0)
            u[2] = len(payload)
            updated = True
        items.append((u, payload))
    if not updated:
        return False
    data_off = ((64 + item_num * 64) + align_sz - 1) // align_sz * align_sz
    out = bytearray(len(src))
    pos = data_off
    for i, (u, payload) in enumerate(items):
        u[3] = pos
        if pos + len(payload) > len(out):
            raise RuntimeError("logo.img overflow")
        out[pos : pos + len(payload)] = payload
        pos = (pos + len(payload) + align_sz - 1) // align_sz * align_sz
        struct.pack_into("<8I32s", out, 64 + i * 64, *u)
    struct.pack_into("<II8sIII", out, 0, 0, 2, b"AML_RES!", pos, item_num, align_sz)
    crc = zlib.crc32(out[4:pos]) & 0xFFFFFFFF
    struct.pack_into("<I", out, 0, crc)
    logo_out.write_bytes(out)
    return True


def _flash_adaptive_bootlogo(cfg: ToolkitConfig, serial: str, info: dict, bak_dir: pathlib.Path, log: Callable[[str], None]) -> None:
    stock_bmp = bak_dir / "bootup.bmp"
    if not stock_bmp.exists() or not cfg.bootup_bmp.exists():
        return
    try:
        out_bmp = cfg.work_dir / f"{_backup_key(info)}_bootup.bmp"
        bmp_md5 = _build_matching_bootup_bmp(stock_bmp, cfg.bootup_bmp, out_bmp)
        _, _, bpp, _ = struct.unpack_from("<II14xHH", stock_bmp.read_bytes(), 14)
        log(f"Confirmed stock U-Boot BMP ({bpp}bpp); flashing matched bootup.bmp (md5={bmp_md5})...")
        run(["adb", "-s", serial, "push", str(out_bmp), "/data/local/tmp/_ojtk_bootup.bmp"], timeout=30)
        root_shell(
            serial,
            "mount -o rw,remount /mnt/vendor/odm_ext && "
            "mkdir -p /mnt/vendor/odm_ext/logo_files && "
            "cp /data/local/tmp/_ojtk_bootup.bmp /mnt/vendor/odm_ext/logo_files/bootup.bmp && "
            "chmod 644 /mnt/vendor/odm_ext/logo_files/bootup.bmp && "
            "rm -f /data/local/tmp/_ojtk_bootup.bmp && sync && "
            "mount -o ro,remount /mnt/vendor/odm_ext",
            timeout=30,
        )
        logo_bak = bak_dir / "logo.img"
        if logo_bak.exists():
            logo_out = cfg.work_dir / f"{_backup_key(info)}_logo.img"
            if _patch_logo_partition(logo_bak, out_bmp, logo_out):
                run(["adb", "-s", serial, "push", str(logo_out), "/data/local/tmp/_ojtk_logo.img"], timeout=30)
                root_shell(
                    serial,
                    "LBLK=/dev/block/by-name/logo; [ -e \"$LBLK\" ] || LBLK=$(find /dev/block -name 'logo' 2>/dev/null | head -n 1); "
                    "[ -n \"$LBLK\" ] && dd if=/data/local/tmp/_ojtk_logo.img of=\"$LBLK\" bs=1048576 2>/dev/null; "
                    "rm -f /data/local/tmp/_ojtk_logo.img; sync",
                    timeout=30,
                )
                log("Updated logo partition (AML_RES! bootup).")
    except Exception as e:
        log(f"Bootlogo adapt/flash skipped: {e}")


def _extract_magisk_assets(magisk_apk: pathlib.Path, abi: str, out_dir: pathlib.Path) -> None:
    lib_abi = "arm64-v8a" if "arm64" in abi else "armeabi-v7a"
    with zipfile.ZipFile(magisk_apk, "r") as z:
        for member in z.namelist():
            if member.startswith("assets/") and member.endswith(".sh"):
                (out_dir / pathlib.Path(member).name).write_bytes(z.read(member))
            elif member.startswith(f"lib/{lib_abi}/") and member.endswith(".so"):
                name = pathlib.Path(member).name
                if name.startswith("lib") and name.endswith(".so"):
                    (out_dir / name[3:-3]).write_bytes(z.read(member))
            elif lib_abi == "arm64-v8a" and member == "lib/armeabi-v7a/libmagisk32.so":
                (out_dir / "magisk32").write_bytes(z.read(member))


DEFAULT_MODULE_URLS: List[str] = [
    "https://github.com/tro6/new-flash/releases/download/v1/jio_stb_core.zip",
    "https://github.com/tro6/new-flash/releases/download/v1/jio_assistant_mic.zip",
    "https://github.com/tro6/new-flash/releases/download/v1/jio_bt_hires_codecs.zip",
    "https://github.com/tro6/new-flash/releases/download/v1/jio_files_documentsui.zip",
    "https://github.com/tro6/new-flash/releases/download/v1/jio_packageinstaller_fix.zip",
    "https://github.com/tro6/new-flash/releases/download/v1/jio_remote_remapper.zip",
    "https://github.com/tro6/new-flash/releases/download/v1/MindTheGapps-11.0.0-arm-ATV-Magisk.zip",
    "https://github.com/tro6/new-flash/releases/download/v1/backup.atvl",
    "https://github.com/tro6/new-flash/releases/download/v1/nuvio_tv.apk",
]


def sanitize_module_urls(raw_urls: Optional[List[str]]) -> List[str]:
    """Keep valid http(s) direct links safe to embed inside a POSIX shell script."""
    if raw_urls is None:
        return list(DEFAULT_MODULE_URLS)
    cleaned: List[str] = []
    seen = set()
    for item in raw_urls:
        url = str(item or "").strip()
        if not url or url.startswith("#"):
            continue
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            continue
        if any(ch in url for ch in ('"', "'", "`", "$", "\\", "\n", "\r", " ", "\t")):
            continue
        if url not in seen:
            seen.add(url)
            cleaned.append(url)
    return cleaned


def _build_linkmgr_files() -> tuple:
    """Return (httpd_conf, api_sh, index_html) for the 10-minute boot-time LAN link editor (port 8767)."""
    httpd_conf = "A:*\n*.sh:/system/bin/sh\n*.cgi:/system/bin/sh\n"

    api_sh = (
        "#!/system/bin/sh\n"
        "CONF=\"/data/adb/jio_module_urls.txt\"\n"
        "DEFAULTS=\"/data/adb/jio_module_urls.default\"\n"
        "SEED_MARK=\"/data/adb/.jio_seeded_urls\"\n"
        "LOCK_DIR=\"/data/local/tmp/.jio_persist.lock\"\n"
        "PERSIST=\"/debug_ramdisk/jio_persist.sh\"\n"
        "MAGISK=\"/debug_ramdisk/magisk\"\n"
        "BB=\"/data/adb/magisk/busybox\"\n"
        "MAX_BYTES=262144000\n\n"
        "printf \"HTTP/1.0 200 OK\\r\\n\"\n"
        "printf \"Content-Type: application/json\\r\\n\"\n"
        "printf \"Cache-Control: no-store\\r\\n\"\n"
        "printf \"Access-Control-Allow-Origin: *\\r\\n\\r\\n\"\n\n"
        "ACTION=\"$(echo \"$QUERY_STRING\" | tr '&' '\\n' | sed -n 's/^action=//p' | head -n 1)\"\n\n"
        "is_safe_url() {\n"
        "    case \"$1\" in\n"
        "        http://*|https://*) ;;\n"
        "        *) return 1 ;;\n"
        "    esac\n"
        "    case \"$1\" in\n"
        "        *\\\"*|*\\'*|*\\`*|*\\$*|*\\\\*|*';'*|*'&'*|*'|'*|*' '*|*'\\t'*) return 1 ;;\n"
        "    esac\n"
        "    return 0\n"
        "}\n\n"
        "acquire_lock() {\n"
        "    if [ -d \"$LOCK_DIR\" ]; then\n"
        "        _lpid=\"$(cat \"$LOCK_DIR/pid\" 2>/dev/null)\"\n"
        "        if [ -z \"$_lpid\" ] || [ ! -d \"/proc/$_lpid\" ]; then\n"
        "            rm -rf \"$LOCK_DIR\" 2>/dev/null || true\n"
        "        fi\n"
        "    fi\n"
        "    if mkdir \"$LOCK_DIR\" 2>/dev/null; then\n"
        "        echo \"$$\" > \"$LOCK_DIR/pid\" 2>/dev/null || true\n"
        "        return 0\n"
        "    fi\n"
        "    return 1\n"
        "}\n\n"
        "json_escape() {\n"
        "    sed 's/\\\\/\\\\\\\\/g; s/\"/\\\\\"/g' | tr '\\r' ' ' | awk '{printf \"%s\\\\n\", $0}'\n"
        "}\n\n"
        "case \"$ACTION\" in\n"
        "    get_urls)\n"
        "        SRC=\"$DEFAULTS\"\n"
        "        USING=\"defaults\"\n"
        "        if [ -f \"$CONF\" ]; then\n"
        "            SRC=\"$CONF\"\n"
        "            USING=\"custom\"\n"
        "        fi\n"
        "        if [ -f \"$SRC\" ]; then\n"
        "            awk -v u=\"$USING\" 'BEGIN{printf \"{\\\"source\\\":\\\"%s\\\",\\\"urls\\\":\\\"\", u}{gsub(/\\\\/, \"\\\\\\\\\"); gsub(/\"/, \"\\\\\\\"\"); gsub(/\\r/, \"\"); printf \"%s\\\\n\", $0}END{print \"\\\"}\"}' \"$SRC\"\n"
        "        else\n"
        "            printf '{\"source\":\"none\",\"urls\":\"\"}\\n'\n"
        "        fi\n"
        "        ;;\n"
        "    save_urls|save_and_sync)\n"
        "        [ \"$REQUEST_METHOD\" = \"POST\" ] || { printf '{\"error\":\"POST required\"}\\n'; exit 0; }\n"
        "        TMP=\"/data/local/tmp/_jio_urls_in\"\n"
        "        if [ -n \"$CONTENT_LENGTH\" ] && [ \"$CONTENT_LENGTH\" -gt 0 ]; then\n"
        "            head -c \"$CONTENT_LENGTH\" | tr -d '\\r' > \"$TMP\"\n"
        "        else\n"
        "            cat | tr -d '\\r' > \"$TMP\"\n"
        "        fi\n"
        "        OUT=\"${CONF}.tmp\"\n"
        "        : > \"$OUT\"\n"
        "        KEPT=0\n"
        "        SKIPPED=0\n"
        "        while IFS= read -r line || [ -n \"$line\" ]; do\n"
        "            line=\"$(echo \"$line\" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')\"\n"
        "            [ -z \"$line\" ] && continue\n"
        "            case \"$line\" in \\#*) continue ;; esac\n"
        "            if is_safe_url \"$line\"; then\n"
        "                grep -Fqx \"$line\" \"$OUT\" 2>/dev/null || { echo \"$line\" >> \"$OUT\"; KEPT=$((KEPT + 1)); }\n"
        "            else\n"
        "                SKIPPED=$((SKIPPED + 1))\n"
        "            fi\n"
        "        done < \"$TMP\"\n"
        "        rm -f \"$TMP\"\n"
        "        mv -f \"$OUT\" \"$CONF\"\n"
        "        chmod 644 \"$CONF\"\n"
        "        SYNC_MSG=\"saved\"\n"
        "        if [ \"$ACTION\" = \"save_and_sync\" ]; then\n"
        "            rm -f /data/adb/.jio_auto_rebooted\n"
        "            if [ -x \"$PERSIST\" ]; then\n"
        "                if [ -x \"$BB\" ] && \"$BB\" --list 2>/dev/null | grep -qx setsid; then\n"
        "                    \"$BB\" setsid /system/bin/sh \"$PERSIST\" --sync-only </dev/null >/dev/null 2>&1 &\n"
        "                else\n"
        "                    nohup /system/bin/sh \"$PERSIST\" --sync-only </dev/null >/dev/null 2>&1 &\n"
        "                fi\n"
        "                SYNC_MSG=\"sync_started\"\n"
        "            else\n"
        "                SYNC_MSG=\"persist_script_missing\"\n"
        "            fi\n"
        "        fi\n"
        "        printf '{\"status\":\"ok\",\"saved\":%d,\"skipped\":%d,\"sync\":\"%s\"}\\n' \"$KEPT\" \"$SKIPPED\" \"$SYNC_MSG\"\n"
        "        ;;\n"
        "    upload_zip)\n"
        "        [ \"$REQUEST_METHOD\" = \"POST\" ] || { printf '{\"error\":\"POST required\"}\\n'; exit 0; }\n"
        "        [ -x \"$MAGISK\" ] || { printf '{\"error\":\"Magisk binary missing\"}\\n'; exit 0; }\n"
        "        if [ -z \"$CONTENT_LENGTH\" ] || [ \"$CONTENT_LENGTH\" -le 0 ]; then\n"
        "            printf '{\"error\":\"Empty upload\"}\\n'; exit 0\n"
        "        fi\n"
        "        if [ \"$CONTENT_LENGTH\" -gt \"$MAX_BYTES\" ]; then\n"
        "            printf '{\"error\":\"File too large (max 250 MB)\"}\\n'; exit 0\n"
        "        fi\n"
        "        FREE_KB=\"$(df -k /data 2>/dev/null | awk 'NR==2{print $4}')\"\n"
        "        NEED_KB=$(( (CONTENT_LENGTH / 1024) * 2 + 51200 ))\n"
        "        if [ -n \"$FREE_KB\" ] && [ \"$FREE_KB\" -lt \"$NEED_KB\" ]; then\n"
        "            printf '{\"error\":\"Not enough free space on /data\"}\\n'; exit 0\n"
        "        fi\n"
        "        if ! acquire_lock; then\n"
        "            printf '{\"error\":\"Another sync or install is already running. Try again in a moment.\"}\\n'; exit 0\n"
        "        fi\n"
        "        TMP_ZIP=\"/data/local/tmp/_jio_upload.zip\"\n"
        "        trap 'rm -f \"$TMP_ZIP\"; rm -rf \"$LOCK_DIR\" 2>/dev/null || true' EXIT\n"
        "        rm -f \"$TMP_ZIP\"\n"
        "        head -c \"$CONTENT_LENGTH\" > \"$TMP_ZIP\"\n"
        "        ACTUAL=\"$(wc -c < \"$TMP_ZIP\" 2>/dev/null | tr -d ' ')\"\n"
        "        if [ -z \"$ACTUAL\" ] || [ \"$ACTUAL\" -ne \"$CONTENT_LENGTH\" ]; then\n"
        "            printf '{\"error\":\"Incomplete upload (%s/%s bytes)\"}\\n' \"${ACTUAL:-0}\" \"$CONTENT_LENGTH\"; exit 0\n"
        "        fi\n"
        "        MAGIC=\"\"\n"
        "        if [ -x \"$BB\" ]; then\n"
        "            MAGIC=\"$(\"$BB\" dd if=\"$TMP_ZIP\" bs=1 count=4 2>/dev/null | \"$BB\" od -An -tx1 2>/dev/null | tr -d ' \\n')\"\n"
        "        fi\n"
        "        if [ -n \"$MAGIC\" ] && [ \"$MAGIC\" != \"504b0304\" ]; then\n"
        "            printf '{\"error\":\"Rejected: not a valid ZIP file\"}\\n'; exit 0\n"
        "        fi\n"
        "        if [ -x \"$BB\" ] && \"$BB\" --list 2>/dev/null | grep -qx unzip; then\n"
        "            if ! \"$BB\" unzip -l \"$TMP_ZIP\" 2>/dev/null | awk '{print $4}' | grep -qx 'module.prop'; then\n"
        "                printf '{\"error\":\"Rejected: ZIP does not contain module.prop (not a Magisk module)\"}\\n'; exit 0\n"
        "            fi\n"
        "        fi\n"
        "        OUT_LOG=\"$(\"$MAGISK\" --install-module \"$TMP_ZIP\" 2>&1)\"\n"
        "        RC=$?\n"
        "        ESC_LOG=\"$(echo \"$OUT_LOG\" | tail -n 20 | json_escape)\"\n"
        "        if [ \"$RC\" -eq 0 ]; then\n"
        "            printf '{\"status\":\"ok\",\"message\":\"Module installed. Reboot when ready to activate.\",\"output\":\"%s\"}\\n' \"$ESC_LOG\"\n"
        "        else\n"
        "            printf '{\"error\":\"Install failed (rc=%d)\",\"output\":\"%s\"}\\n' \"$RC\" \"$ESC_LOG\"\n"
        "        fi\n"
        "        ;;\n"
        "    reset_defaults)\n"
        "        rm -f \"$CONF\"\n"
        "        printf '{\"status\":\"ok\",\"source\":\"defaults\"}\\n'\n"
        "        ;;\n"
        "    reboot)\n"
        "        [ \"$REQUEST_METHOD\" = \"POST\" ] || { printf '{\"error\":\"POST required\"}\\n'; exit 0; }\n"
        "        printf '{\"status\":\"rebooting\"}\\n'\n"
        "        (sleep 1; sync; reboot) >/dev/null 2>&1 &\n"
        "        ;;\n"
        "    url_status)\n"
        "        STATUS_FILE=\"/data/adb/.jio_url_status\"\n"
        "        printf '{\"items\":['\n"
        "        FIRST=1\n"
        "        SRC=\"$DEFAULTS\"\n"
        "        [ -f \"$CONF\" ] && SRC=\"$CONF\"\n"
        "        if [ -f \"$SRC\" ]; then\n"
        "            while IFS= read -r line || [ -n \"$line\" ]; do\n"
        "                line=\"$(echo \"$line\" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')\"\n"
        "                [ -z \"$line\" ] && continue\n"
        "                case \"$line\" in \\#*) continue ;; esac\n"
        "                ST=\"failed\"\n"
        "                DT=\"not installed\"\n"
        "                if [ -f \"$SEED_MARK\" ] && grep -Fqx \"$line\" \"$SEED_MARK\" 2>/dev/null; then\n"
        "                    ST=\"ok\"\n"
        "                    DT=\"done\"\n"
        "                fi\n"
        "                if [ -f \"$STATUS_FILE\" ]; then\n"
        "                    ROW=\"$(grep -F \"$(printf '%s\\t' \"$line\")\" \"$STATUS_FILE\" 2>/dev/null | tail -n 1)\"\n"
        "                    if [ -n \"$ROW\" ]; then\n"
        "                        RST=\"$(printf '%s' \"$ROW\" | cut -f2)\"\n"
        "                        RDT=\"$(printf '%s' \"$ROW\" | cut -f3)\"\n"
        "                        if [ -n \"$RST\" ]; then ST=\"$RST\"; fi\n"
        "                        if [ -n \"$RDT\" ]; then DT=\"$RDT\"; fi\n"
        "                    fi\n"
        "                fi\n"
        "                ESC_U=\"$(printf '%s' \"$line\" | sed 's/\\\\/\\\\\\\\/g; s/\"/\\\\\"/g')\"\n"
        "                ESC_D=\"$(printf '%s' \"$DT\" | sed 's/\\\\/\\\\\\\\/g; s/\"/\\\\\"/g')\"\n"
        "                [ \"$FIRST\" -eq 1 ] && FIRST=0 || printf ','\n"
        "                printf '{\"url\":\"%s\",\"state\":\"%s\",\"detail\":\"%s\"}' \"$ESC_U\" \"$ST\" \"$ESC_D\"\n"
        "            done < \"$SRC\"\n"
        "        fi\n"
        "        SYNCING=0\n"
        "        [ -d \"$LOCK_DIR\" ] && SYNCING=1\n"
        "        printf '],\"syncing\":%d}\\n' \"$SYNCING\"\n"
        "        ;;\n"
        "    status)\n"
        "        SYNCING=0\n"
        "        [ -d \"$LOCK_DIR\" ] && SYNCING=1\n"
        "        IP=\"$(ip -4 addr show wlan0 2>/dev/null | sed -n 's/.*inet \\([0-9.]*\\).*/\\1/p' | head -n 1)\"\n"
        "        [ -z \"$IP\" ] && IP=\"$(ip -4 addr show eth0 2>/dev/null | sed -n 's/.*inet \\([0-9.]*\\).*/\\1/p' | head -n 1)\"\n"
        "        SEEDED=0\n"
        "        [ -f \"$SEED_MARK\" ] && SEEDED=\"$(wc -l < \"$SEED_MARK\" 2>/dev/null | tr -d ' ')\"\n"
        "        UP=\"$(awk '{print int($1)}' /proc/uptime 2>/dev/null)\"\n"
        "        printf '{\"ip\":\"%s\",\"port\":8767,\"syncing\":%d,\"seeded_count\":%s,\"uptime_s\":%s}\\n' \"$IP\" \"$SYNCING\" \"${SEEDED:-0}\" \"${UP:-0}\"\n"
        "        ;;\n"
        "    *)\n"
        "        printf '{\"status\":\"ready\",\"actions\":\"get_urls|save_urls|save_and_sync|upload_zip|reset_defaults|reboot|url_status|status\"}\\n'\n"
        "        ;;\n"
        "esac\n"
    )

    index_html = (
        "<!DOCTYPE html>\n"
        "<html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n"
        "<title>JioSTB Module Manager</title>\n"
        "<style>\n"
        "body{margin:0;padding:16px;font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#141619;color:#e2e6ec}\n"
        ".card{max-width:780px;margin:0 auto 12px;background:#1c1f24;border:1px solid #2d323b;border-radius:6px;padding:14px}\n"
        "h2{margin:0 0 4px;font-size:16px}.sub{color:#8c95a3;font-size:12px;margin-bottom:10px}\n"
        "textarea{width:100%;box-sizing:border-box;background:#101214;color:#e2e6ec;border:1px solid #343a45;border-radius:4px;padding:8px;font-family:monospace;font-size:12px;line-height:1.4}\n"
        ".row{display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;align-items:center}\n"
        "button{background:#282d36;color:#e2e6ec;border:1px solid #3c4350;border-radius:4px;padding:6px 12px;cursor:pointer;font-size:12px}\n"
        "button:hover{background:#333a45}.pri{background:#2563eb;border-color:#2563eb;color:#fff}.warn{background:#78350f;border-color:#92400e}\n"
        ".drop{border:2px dashed #3c4350;border-radius:6px;padding:24px;text-align:center;color:#9aa3b2;cursor:pointer;background:#16181c}\n"
        ".drop.over{border-color:#2563eb;color:#e2e6ec;background:#172033}\n"
        "#msg,#zmsg{color:#9aa3b2;font-size:12px}pre{background:#0d0f11;border:1px solid #252930;border-radius:4px;padding:8px;font-size:11px;white-space:pre-wrap;display:none}\n"
        ".slist{margin-top:10px;border-top:1px solid #2d323b;padding-top:8px;display:flex;flex-direction:column;gap:5px}\n"
        ".srow{display:flex;align-items:center;gap:8px;font-size:12px;font-family:monospace;word-break:break-all}\n"
        ".dot{width:10px;height:10px;border-radius:50%;flex:0 0 10px;background:#ef4444}\n"
        ".dot.ok{background:#22c55e}.dot.installing{background:#eab308}.dot.failed{background:#ef4444}\n"
        ".sdt{color:#8c95a3;font-size:11px;margin-left:auto;white-space:nowrap}\n"
        "</style></head><body>\n"
        "<div class=\"card\">\n"
        "<h2>JioSTB Module Links</h2>\n"
        "<div class=\"sub\">One direct http(s) URL per line: .apk / .apkm installs, Magisk module .zip installs, any other file saves to Downloads. Unreachable links are skipped safely. This page auto-closes 10 minutes after boot.</div>\n"
        "<textarea id=\"u\" rows=\"10\" placeholder=\"https://example.com/module.zip\"></textarea>\n"
        "<div class=\"row\">\n"
        "<button id=\"save\">Save</button>\n"
        "<button id=\"sync\" class=\"pri\">Save &amp; Sync New Links</button>\n"
        "<button id=\"reset\">Reset Defaults</button>\n"
        "<button id=\"reboot\" class=\"warn\">Reboot STB</button>\n"
        "<span id=\"msg\">Loading...</span>\n"
        "</div>\n"
        "<div id=\"slist\" class=\"slist\"></div>\n"
        "</div>\n"
        "<div class=\"card\">\n"
        "<h2>Install Module (.zip)</h2>\n"
        "<div class=\"sub\">Validates ZIP header, free space &amp; module.prop before installing. Never auto-reboots so you can check output first.</div>\n"
        "<div id=\"drop\" class=\"drop\">Drag &amp; drop a Magisk module .zip here, or click to pick a file</div>\n"
        "<input id=\"fi\" type=\"file\" accept=\".zip\" style=\"display:none\">\n"
        "<div class=\"row\"><span id=\"zmsg\">Ready</span></div>\n"
        "<pre id=\"zlog\"></pre>\n"
        "</div>\n"
        "<script>\n"
        "const u=document.getElementById('u'),m=document.getElementById('msg'),sl=document.getElementById('slist'),drop=document.getElementById('drop'),fi=document.getElementById('fi'),zm=document.getElementById('zmsg'),zl=document.getElementById('zlog');\n"
        "function fname(url){try{return decodeURIComponent(url.split('?')[0].split('/').pop()||url);}catch(e){return url;}}\n"
        "async function loadStatus(){try{const r=await fetch('/cgi-bin/api.sh?action=url_status');const d=await r.json();sl.innerHTML='';(d.items||[]).forEach(it=>{const row=document.createElement('div');row.className='srow';const dot=document.createElement('span');dot.className='dot '+(it.state==='ok'?'ok':(it.state==='installing'?'installing':'failed'));const nm=document.createElement('span');nm.textContent=fname(it.url);nm.title=it.url;const dt=document.createElement('span');dt.className='sdt';dt.textContent=it.detail||it.state;row.appendChild(dot);row.appendChild(nm);row.appendChild(dt);sl.appendChild(row);});}catch(e){}}\n"
        "async function load(){try{const r=await fetch('/cgi-bin/api.sh?action=get_urls');const d=await r.json();u.value=d.urls||'';m.textContent='Source: '+d.source;loadStatus();}catch(e){m.textContent='Error: '+e.message;}}\n"
        "async function post(act){m.textContent='Working...';try{const r=await fetch('/cgi-bin/api.sh?action='+act,{method:'POST',body:u.value});const d=await r.json();m.textContent=d.error?('Error: '+d.error):('Saved '+d.saved+', skipped '+d.skipped+(d.sync==='sync_started'?' (syncing new links...)':''));loadStatus();}catch(e){m.textContent='Error: '+e.message;}}\n"
        "async function uploadZip(f){if(!f)return;if(!f.name.toLowerCase().endsWith('.zip')){zm.textContent='Rejected: select a .zip file';return;}if(f.size>262144000){zm.textContent='Rejected: file exceeds 250 MB';return;}zm.textContent='Uploading & validating '+f.name+'...';zl.style.display='none';try{const r=await fetch('/cgi-bin/api.sh?action=upload_zip',{method:'POST',body:f});const d=await r.json();if(d.output){zl.textContent=d.output.replace(/\\\\n/g,'\\n');zl.style.display='block';}zm.textContent=d.error?('Error: '+d.error):d.message;}catch(e){zm.textContent='Upload error: '+e.message;}}\n"
        "document.getElementById('save').onclick=()=>post('save_urls');\n"
        "document.getElementById('sync').onclick=()=>post('save_and_sync');\n"
        "document.getElementById('reset').onclick=async()=>{await fetch('/cgi-bin/api.sh?action=reset_defaults');load();};\n"
        "document.getElementById('reboot').onclick=async()=>{if(confirm('Reboot STB now?')){await fetch('/cgi-bin/api.sh?action=reboot',{method:'POST'});m.textContent='Rebooting...';}};\n"
        "drop.onclick=()=>fi.click();fi.onchange=()=>uploadZip(fi.files[0]);\n"
        "drop.ondragover=e=>{e.preventDefault();drop.classList.add('over');};\n"
        "drop.ondragleave=()=>drop.classList.remove('over');\n"
        "drop.ondrop=e=>{e.preventDefault();drop.classList.remove('over');uploadZip(e.dataTransfer.files[0]);};\n"
        "load();\n"
        "setInterval(loadStatus,3000);\n"
        "</script></body></html>\n"
    )
    return httpd_conf, api_sh, index_html


def _build_persist_sh(module_urls: Optional[List[str]] = None) -> str:
    urls = sanitize_module_urls(module_urls)
    hosts: List[str] = []
    for u in urls:
        h = urllib.parse.urlparse(u).hostname or ""
        if h and h not in hosts:
            hosts.append(h)
    if any("github.com" in h for h in hosts):
        for extra in ("github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"):
            if extra not in hosts:
                hosts.append(extra)

    urls_block = "\n".join(urls)
    hosts_block = "\n".join(hosts)
    httpd_conf, api_sh, index_html = _build_linkmgr_files()

    return (
        "#!/system/bin/sh\n"
        "# Runs on boot_completed via boot.img overlay.d (survives factory reset)\n"
        "# Never use set -e; every command is guarded so it cannot crash.\n"
        "MODE=\"$1\"\n"
        "MAGISK=\"/debug_ramdisk/magisk\"\n"
        "CURL=\"/debug_ramdisk/curl\"\n"
        "BB=\"/data/adb/magisk/busybox\"\n"
        "DEFAULTS_FILE=\"/data/adb/jio_module_urls.default\"\n"
        "CUSTOM_FILE=\"/data/adb/jio_module_urls.txt\"\n"
        "WWW_DIR=\"/data/adb/jio_linkmgr/www\"\n\n"
        "# Self-heal /data/adb/magisk from baked overlay.d binaries after a hard factory reset\n"
        "if [ \"$MODE\" != \"--httpd\" ] && { [ ! -x \"$BB\" ] || [ ! -f \"/data/adb/magisk/util_functions.sh\" ]; }; then\n"
        "    if [ -x \"/debug_ramdisk/busybox\" ] && [ -f \"/debug_ramdisk/util_functions.sh\" ]; then\n"
        "        mkdir -p /data/adb/magisk /data/adb/modules /data/adb/post-fs-data.d /data/adb/service.d 2>/dev/null || true\n"
        "        [ -x \"$BB\" ] || cp -f /debug_ramdisk/busybox \"$BB\" 2>/dev/null || true\n"
        "        [ -f \"/data/adb/magisk/util_functions.sh\" ] || cp -f /debug_ramdisk/util_functions.sh /data/adb/magisk/util_functions.sh 2>/dev/null || true\n"
        "        chmod 755 \"$BB\" 2>/dev/null || true\n"
        "        chmod 644 /data/adb/magisk/util_functions.sh 2>/dev/null || true\n"
        "        chown -R 0:0 /data/adb/magisk 2>/dev/null || true\n"
        "    fi\n"
        "fi\n\n"
        "if [ \"$MODE\" = \"--httpd\" ]; then\n"
        "    i=0\n"
        "    while [ ! -f \"$WWW_DIR/index.html\" ] && [ \"$i\" -lt 60 ]; do\n"
        "        sleep 2\n"
        "        i=$((i + 1))\n"
        "    done\n"
        "    if [ -x \"$BB\" ] && [ -f \"$WWW_DIR/index.html\" ]; then\n"
        "        exec \"$BB\" timeout 600 \"$BB\" httpd -f -p 8767 -h \"$WWW_DIR\" -c \"$WWW_DIR/httpd.conf\"\n"
        "    fi\n"
        "    exit 0\n"
        "fi\n\n"
        "if [ \"$MODE\" != \"--sync-only\" ]; then\n"
        "# 1. Keep ADB enabled forever & ensure /data/adb/magisk + permissive\n"
        "setenforce 0 2>/dev/null || true\n"
        "mkdir -p /data/adb/magisk 2>/dev/null || true\n"
        "if [ -x \"$MAGISK\" ]; then\n"
        "    \"$MAGISK\" --sqlite \"INSERT OR REPLACE INTO policies (uid, policy, until, logging, notification) VALUES (2000, 2, 0, 1, 0);\" >/dev/null 2>&1 || true\n"
        "fi\n"
        "setprop service.adb.tcp.port 5555 2>/dev/null || true\n"
        "settings put global adb_enabled 1 2>/dev/null || true\n"
        "settings put global development_settings_enabled 1 2>/dev/null || true\n"
        "settings put global device_provisioned 1 2>/dev/null || true\n"
        "settings put secure user_setup_complete 1 2>/dev/null || true\n"
        "settings put secure tv_user_setup_complete 1 2>/dev/null || true\n\n"
        "# 2. Debloat Jio bloatware, setup & FOTA packages safely\n"
        "PKGS=\"\n"
        "com.jiostb.fti\n"
        "com.jio.universalsetup\n"
        "com.android.app.jio.voiceassist\n"
        "com.media.jio.sso.stb\n"
        "com.jio.dialserver\n"
        "com.jio.store\n"
        "com.jio.stb.catv\n"
        "com.rjil.jiostbsetting\n"
        "com.omni.simplesetup\n"
        "com.netflix.partnertoken\n"
        "com.jio.stb.rcuupdate\n"
        "com.jio.stb.hotellauncher\n"
        "com.jio.smartmemorymanager\n"
        "com.jio.jiosmartsecurityserver\n"
        "com.jiostb.inactivitytimer\n"
        "com.omni.touchclient\n"
        "com.jio.stbwidget\n"
        "com.jio.stb.jioservice\n"
        "com.jio.remote.btserver\n"
        "com.aksys.jiogamepad\n"
        "com.jio.httpupdate\n"
        "com.jio.usbupdate\n"
        "com.jio.tr069\n"
        "com.jio.stb.tifextn\n"
        "com.jio.profileutility\n"
        "com.jio.web\n"
        "com.android.talkback\n"
        "com.rjl.mobileremote.receiver\n"
        "\"\n"
        "for pkg in $PKGS; do\n"
        "    if pm path \"$pkg\" >/dev/null 2>&1; then\n"
        "        pm disable-user --user 0 \"$pkg\" >/dev/null 2>&1 || true\n"
        "    fi\n"
        "done\n"
        "am force-stop com.jiostb.fti 2>/dev/null || true\n"
        "am force-stop com.jio.universalsetup 2>/dev/null || true\n"
        "if pm path com.google.android.inputmethod.latin >/dev/null 2>&1; then\n"
        "    ime enable com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME >/dev/null 2>&1 || true\n"
        "    ime set com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME >/dev/null 2>&1 || true\n"
        "    if pm path com.reverie.swalekh.abctv >/dev/null 2>&1; then\n"
        "        ime disable com.reverie.swalekh.abctv/com.reverie.swalekh.tv.SoftKeyboard >/dev/null 2>&1 || true\n"
        "        pm disable-user --user 0 com.reverie.swalekh.abctv >/dev/null 2>&1 || true\n"
        "        am force-stop com.reverie.swalekh.abctv >/dev/null 2>&1 || true\n"
        "    fi\n"
        "    if pm path com.jio.keyboard.swarachakra >/dev/null 2>&1; then\n"
        "        pm disable-user --user 0 com.jio.keyboard.swarachakra >/dev/null 2>&1 || true\n"
        "        am force-stop com.jio.keyboard.swarachakra >/dev/null 2>&1 || true\n"
        "    fi\n"
        "fi\n\n"
        "# 2a. Auto-install baked jio_bootloop_protector if missing (survives factory reset)\n"
        "BLP_DIR=\"/data/adb/modules/jio_bootloop_protector\"\n"
        "if [ ! -f \"$BLP_DIR/module.prop\" ]; then\n"
        "    mkdir -p \"$BLP_DIR\" 2>/dev/null || true\n"
        "    cat <<'__OJTK_BLP_PROP__' > \"$BLP_DIR/module.prop\"\n"
        "id=jio_bootloop_protector\n"
        "name=Jio STB Magisk Bootloop Protector\n"
        "version=v1.0\n"
        "versionCode=1\n"
        "author=OpenJioSTB\n"
        "description=Automatically disables Magisk modules if 3 consecutive boots fail to reach sys.boot_completed=1.\n"
        "__OJTK_BLP_PROP__\n"
        "    cat <<'__OJTK_BLP_PFSD__' > \"$BLP_DIR/post-fs-data.sh\"\n"
        "#!/system/bin/sh\n"
        "CNT_FILE=/cache/.ojtk_boot_count\n"
        "[ -d /cache ] || CNT_FILE=/data/adb/.ojtk_boot_count\n"
        "CNT=$(cat \"$CNT_FILE\" 2>/dev/null || echo 0)\n"
        "case \"$CNT\" in ''|*[!0-9]*) CNT=0 ;; esac\n"
        "CNT=$((CNT + 1))\n"
        "echo \"$CNT\" > \"$CNT_FILE\"\n"
        "if [ \"$CNT\" -ge 3 ]; then\n"
        "  for m in /data/adb/modules/*; do\n"
        "    [ -d \"$m\" ] || continue\n"
        "    [ \"$(basename \"$m\")\" = \"jio_bootloop_protector\" ] && continue\n"
        "    touch \"$m/disable\"\n"
        "  done\n"
        "  echo 0 > \"$CNT_FILE\"\n"
        "  reboot\n"
        "fi\n"
        "__OJTK_BLP_PFSD__\n"
        "    cat <<'__OJTK_BLP_SVC__' > \"$BLP_DIR/service.sh\"\n"
        "#!/system/bin/sh\n"
        "i=0\n"
        "while [ \"$(getprop sys.boot_completed)\" != \"1\" ] && [ $i -lt 90 ]; do\n"
        "  sleep 1\n"
        "  i=$((i + 1))\n"
        "done\n"
        "if [ \"$(getprop sys.boot_completed)\" = \"1\" ]; then\n"
        "  echo 0 > /cache/.ojtk_boot_count 2>/dev/null || true\n"
        "  echo 0 > /data/adb/.ojtk_boot_count 2>/dev/null || true\n"
        "fi\n"
        "__OJTK_BLP_SVC__\n"
        "    chmod 644 \"$BLP_DIR/module.prop\" 2>/dev/null || true\n"
        "    chmod 755 \"$BLP_DIR/post-fs-data.sh\" \"$BLP_DIR/service.sh\" 2>/dev/null || true\n"
        "    chown -R 0:0 \"$BLP_DIR\" 2>/dev/null || true\n"
        "fi\n\n"
        "# 2b. Write baked default URLs (never overwrites custom user edits)\n"
        "cat <<'__OJTK_DEFAULTS__' > \"$DEFAULTS_FILE\"\n"
        f"{urls_block}\n"
        "__OJTK_DEFAULTS__\n"
        "chmod 644 \"$DEFAULTS_FILE\" 2>/dev/null || true\n\n"
        "# 2c. Bootstrap lightweight LAN Module Manager UI (auto-stops after 10 minutes)\n"
        "mkdir -p \"$WWW_DIR/cgi-bin\" 2>/dev/null || true\n"
        "cat <<'__OJTK_HTTPD__' > \"$WWW_DIR/httpd.conf\"\n"
        f"{httpd_conf}"
        "__OJTK_HTTPD__\n"
        "cat <<'__OJTK_API__' > \"$WWW_DIR/cgi-bin/api.sh\"\n"
        f"{api_sh}"
        "__OJTK_API__\n"
        "cat <<'__OJTK_HTML__' > \"$WWW_DIR/index.html\"\n"
        f"{index_html}"
        "__OJTK_HTML__\n"
        "chmod 755 \"$WWW_DIR\" \"$WWW_DIR/cgi-bin\" \"$WWW_DIR/cgi-bin/api.sh\" 2>/dev/null || true\n"
        "chmod 644 \"$WWW_DIR/httpd.conf\" \"$WWW_DIR/index.html\" 2>/dev/null || true\n"
        "fi\n\n"
        "# 3. Auto-download missing/new module direct links (unreachable links skipped safely)\n"
        "LOG_FILE=\"/data/adb/jio_persist.log\"\n"
        "STATUS_FILE=\"/data/adb/.jio_url_status\"\n"
        "log() {\n"
        "    echo \"$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null) $*\" >> \"$LOG_FILE\" 2>/dev/null || true\n"
        "}\n"
        "set_status() {\n"
        "    _su=\"$1\"\n"
        "    _ss=\"$2\"\n"
        "    _sd=\"$(printf '%s' \"$3\" | tr '\\t\\r\\n' '   ')\"\n"
        "    touch \"$STATUS_FILE\" 2>/dev/null || true\n"
        "    _st=\"${STATUS_FILE}.tmp\"\n"
        "    grep -Fv \"$(printf '%s\\t' \"$_su\")\" \"$STATUS_FILE\" > \"$_st\" 2>/dev/null || true\n"
        "    printf '%s\\t%s\\t%s\\n' \"$_su\" \"$_ss\" \"$_sd\" >> \"$_st\"\n"
        "    mv -f \"$_st\" \"$STATUS_FILE\" 2>/dev/null || true\n"
        "    chmod 644 \"$STATUS_FILE\" 2>/dev/null || true\n"
        "}\n"
        "LOCK_DIR=\"/data/local/tmp/.jio_persist.lock\"\n"
        "if [ -d \"$LOCK_DIR\" ]; then\n"
        "    _lpid=\"$(cat \"$LOCK_DIR/pid\" 2>/dev/null)\"\n"
        "    if [ -z \"$_lpid\" ] || [ ! -d \"/proc/$_lpid\" ]; then\n"
        "        rm -rf \"$LOCK_DIR\" 2>/dev/null || true\n"
        "    else\n"
        "        find \"$LOCK_DIR\" -maxdepth 0 -mmin +20 -exec rm -rf {} \\; 2>/dev/null || true\n"
        "    fi\n"
        "fi\n"
        "if ! mkdir \"$LOCK_DIR\" 2>/dev/null; then\n"
        "    exit 0\n"
        "fi\n"
        "echo \"$$\" > \"$LOCK_DIR/pid\" 2>/dev/null || true\n"
        "trap 'rm -rf \"$LOCK_DIR\" 2>/dev/null || true' EXIT\n\n"
        "CA_PEM=\"/data/local/tmp/jio_ca.pem\"\n"
        "SEED_MARK=\"/data/adb/.jio_seeded_urls\"\n"
        "touch \"$SEED_MARK\" 2>/dev/null || true\n"
        "touch \"$LOG_FILE\" 2>/dev/null || true\n"
        "chmod 644 \"$LOG_FILE\" 2>/dev/null || true\n"
        "log \"--- jio_persist start (mode=${MODE:-boot}) ---\"\n\n"
        "# First boot after factory reset uses defaults; subsequent boots use custom if present\n"
        "if [ -f \"$CUSTOM_FILE\" ]; then\n"
        "    MODULE_URLS=\"$(cat \"$CUSTOM_FILE\" 2>/dev/null)\"\n"
        "else\n"
        "    MODULE_URLS=\"$(cat \"$DEFAULTS_FILE\" 2>/dev/null)\"\n"
        "fi\n"
        "EXTRA_HOSTS=\"\n"
        f"{hosts_block}\n"
        "\"\n\n"
        "has_pending_urls() {\n"
        "    for url in $MODULE_URLS; do\n"
        "        grep -Fqx \"$url\" \"$SEED_MARK\" 2>/dev/null && continue\n"
        "        FNAME=$(basename \"${url%%\\?*}\")\n"
        "        STEM=\"${FNAME%.zip}\"\n"
        "        if [ -n \"$STEM\" ] && [ -f \"/data/adb/modules/$STEM/module.prop\" ]; then\n"
        "            echo \"$url\" >> \"$SEED_MARK\" 2>/dev/null || true\n"
        "            continue\n"
        "        fi\n"
        "        return 0\n"
        "    done\n"
        "    return 1\n"
        "}\n\n"
        "save_to_downloads() {\n"
        "    _src=\"$1\"\n"
        "    _name=\"$2\"\n"
        "    _url=\"$3\"\n"
        "    [ -z \"$_name\" ] && _name=\"download.bin\"\n"
        "    _i=0\n"
        "    while [ ! -d /sdcard/Download ] && [ \"$_i\" -lt 15 ]; do\n"
        "        sleep 2\n"
        "        _i=$((_i + 1))\n"
        "    done\n"
        "    if [ -d /sdcard/Download ] && cp \"$_src\" \"/sdcard/Download/$_name\" 2>/dev/null; then\n"
        "        chmod 644 \"/sdcard/Download/$_name\" 2>/dev/null || true\n"
        "        echo \"$_url\" >> \"$SEED_MARK\" 2>/dev/null || true\n"
        "        log \"Saved file to /sdcard/Download/$_name\"\n"
        "        return 0\n"
        "    fi\n"
        "    log \"ERROR saving $_name to /sdcard/Download/\"\n"
        "    return 1\n"
        "}\n\n"
        "resolve_ip() {\n"
        "    ping -c 1 -W 2 \"$1\" 2>/dev/null | sed -n 's/^PING [^ ]* (\\([0-9.]*\\)).*/\\1/p' | head -n 1\n"
        "}\n\n"
        "build_resolves() {\n"
        "    RESOLVES=\"\"\n"
        "    DYN_HOSTS=\"$(echo \"$MODULE_URLS\" | sed -n 's|^https\\?://\\([^/:]*\\).*|\\1|p')\"\n"
        "    ALL_HOSTS=\"$(printf '%s\\n%s\\n' \"$EXTRA_HOSTS\" \"$DYN_HOSTS\" | sort -u)\"\n"
        "    for h in $ALL_HOSTS; do\n"
        "        [ -z \"$h\" ] && continue\n"
        "        _ip=$(resolve_ip \"$h\")\n"
        "        if [ -n \"$_ip\" ]; then\n"
        "            RESOLVES=\"$RESOLVES --resolve $h:443:$_ip --resolve $h:80:$_ip\"\n"
        "        fi\n"
        "    done\n"
        "}\n\n"
        "if [ -n \"$(echo $MODULE_URLS)\" ] && [ -x \"$CURL\" ] && [ -x \"$MAGISK\" ]; then\n"
        "    if ! has_pending_urls; then\n"
        "        log \"All module URLs already seeded; nothing to do.\"\n"
        "        exit 0\n"
        "    fi\n\n"
        "    # Wait for /data/adb/magisk env (populated after first-boot ADB probe in Step 4)\n"
        "    WAIT_I=0\n"
        "    while [ ! -x \"$BB\" ] || [ ! -f \"/data/adb/magisk/util_functions.sh\" ]; do\n"
        "        if [ \"$WAIT_I\" -ge 24 ]; then\n"
        "            log \"ERROR: /data/adb/magisk env not ready after 120s; aborting module sync.\"\n"
        "            exit 0\n"
        "        fi\n"
        "        [ \"$WAIT_I\" -eq 0 ] && log \"Waiting for /data/adb/magisk environment...\"\n"
        "        sleep 5\n"
        "        WAIT_I=$((WAIT_I + 1))\n"
        "    done\n\n"
        "    # Wait for network/DNS readiness (Wi-Fi often connects after sys.boot_completed=1)\n"
        "    RESOLVES=\"\"\n"
        "    NET_I=0\n"
        "    while [ \"$NET_I\" -lt 36 ]; do\n"
        "        build_resolves\n"
        "        [ -n \"$RESOLVES\" ] && break\n"
        "        [ \"$NET_I\" -eq 0 ] && log \"Waiting for network/DNS before downloading modules...\"\n"
        "        sleep 5\n"
        "        NET_I=$((NET_I + 1))\n"
        "    done\n"
        "    if [ -z \"$RESOLVES\" ]; then\n"
        "        log \"WARN: DNS resolution timed out after 180s; will still try curl directly.\"\n"
        "    else\n"
        "        log \"Network/DNS ready: $RESOLVES\"\n"
        "    fi\n\n"
        "    cat /system/etc/security/cacerts/*.0 > \"$CA_PEM\" 2>/dev/null || true\n"
        "    CA_OPT=\"\"\n"
        "    [ -s \"$CA_PEM\" ] && CA_OPT=\"--cacert $CA_PEM\"\n"
        "    INSTALLED=0\n"
        "    PASS=1\n"
        "    while [ \"$PASS\" -le 3 ]; do\n"
        "        FAILED=0\n"
        "        IDX=0\n"
        "        if [ \"$PASS\" -gt 1 ]; then\n"
        "            log \"Retry pass $PASS/3: waiting 10s and refreshing DNS...\"\n"
        "            sleep 10\n"
        "            build_resolves\n"
        "        fi\n"
        "        for url in $MODULE_URLS; do\n"
        "            IDX=$((IDX + 1))\n"
        "            if grep -Fqx \"$url\" \"$SEED_MARK\" 2>/dev/null; then\n"
        "                set_status \"$url\" \"ok\" \"installed\"\n"
        "                continue\n"
        "            fi\n"
        "            FNAME=$(basename \"${url%%\\?*}\")\n"
        "            STEM=\"${FNAME%.zip}\"\n"
        "            if [ -n \"$STEM\" ] && [ -f \"/data/adb/modules/$STEM/module.prop\" ]; then\n"
        "                echo \"$url\" >> \"$SEED_MARK\" 2>/dev/null || true\n"
        "                set_status \"$url\" \"ok\" \"installed\"\n"
        "                log \"Already installed: $FNAME\"\n"
        "                continue\n"
        "            fi\n"
        "            TMP_FILE=\"/data/local/tmp/_seed_${IDX}_${FNAME:-module.zip}\"\n"
        "            rm -f \"$TMP_FILE\"\n"
        "            set_status \"$url\" \"installing\" \"downloading\"\n"
        "            log \"Downloading [pass $PASS]: $FNAME\"\n"
        "            CURL_ERR=\"$(\"$CURL\" -fsSL --connect-timeout 15 --max-time 600 $CA_OPT $RESOLVES -o \"$TMP_FILE\" \"$url\" 2>&1)\"\n"
        "            CURL_RC=$?\n"
        "            if [ \"$CURL_RC\" -eq 0 ] && [ -s \"$TMP_FILE\" ]; then\n"
        "                case \"$FNAME\" in\n"
        "                    *.apk|*.APK)\n"
        "                        set_status \"$url\" \"installing\" \"installing apk\"\n"
        "                        INST_OUT=\"$(pm install -r -d \"$TMP_FILE\" 2>&1)\"\n"
        "                        INST_RC=$?\n"
        "                        if [ \"$INST_RC\" -eq 0 ]; then\n"
        "                            echo \"$url\" >> \"$SEED_MARK\" 2>/dev/null || true\n"
        "                            set_status \"$url\" \"ok\" \"installed\"\n"
        "                            log \"Installed APK: $FNAME\"\n"
        "                        else\n"
        "                            FAILED=$((FAILED + 1))\n"
        "                            set_status \"$url\" \"failed\" \"apk rc=$INST_RC\"\n"
        "                            log \"ERROR pm install $FNAME (rc=$INST_RC): $INST_OUT\"\n"
        "                        fi\n"
        "                        ;;\n"
        "                    *.apkm|*.APKM)\n"
        "                        if [ -x \"$BB\" ] && \"$BB\" --list 2>/dev/null | grep -qx unzip; then\n"
        "                            set_status \"$url\" \"installing\" \"installing apkm\"\n"
        "                            APKM_DIR=\"/data/local/tmp/_apkm_${IDX}\"\n"
        "                            rm -rf \"$APKM_DIR\"\n"
        "                            mkdir -p \"$APKM_DIR\"\n"
        "                            \"$BB\" unzip -o \"$TMP_FILE\" '*.apk' -d \"$APKM_DIR\" >/dev/null 2>&1 || true\n"
        "                            APK_CNT=0\n"
        "                            for _a in \"$APKM_DIR\"/*.apk; do\n"
        "                                [ -f \"$_a\" ] && APK_CNT=$((APK_CNT + 1))\n"
        "                            done\n"
        "                            if [ \"$APK_CNT\" -eq 0 ]; then\n"
        "                                rm -rf \"$APKM_DIR\"\n"
        "                                log \"No APKs found inside $FNAME; saving to Downloads\"\n"
        "                                if save_to_downloads \"$TMP_FILE\" \"$FNAME\" \"$url\"; then\n"
        "                                    set_status \"$url\" \"ok\" \"saved to Downloads\"\n"
        "                                else\n"
        "                                    FAILED=$((FAILED + 1))\n"
        "                                    set_status \"$url\" \"failed\" \"save failed\"\n"
        "                                fi\n"
        "                            else\n"
        "                                SID=\"$(pm install-create -r -d 2>/dev/null | sed -n 's/.*\\[\\([0-9]*\\)\\].*/\\1/p' | head -n 1)\"\n"
        "                                W_OK=1\n"
        "                                if [ -z \"$SID\" ]; then\n"
        "                                    W_OK=0\n"
        "                                else\n"
        "                                    for _a in \"$APKM_DIR\"/*.apk; do\n"
        "                                        [ -f \"$_a\" ] || continue\n"
        "                                        _asz=\"$(wc -c < \"$_a\" 2>/dev/null | tr -d ' ')\"\n"
        "                                        _aname=\"$(basename \"$_a\")\"\n"
        "                                        if ! pm install-write -S \"$_asz\" \"$SID\" \"$_aname\" \"$_a\" >/dev/null 2>&1; then\n"
        "                                            W_OK=0\n"
        "                                            break\n"
        "                                        fi\n"
        "                                    done\n"
        "                                fi\n"
        "                                if [ \"$W_OK\" -eq 1 ]; then\n"
        "                                    INST_OUT=\"$(pm install-commit \"$SID\" 2>&1)\"\n"
        "                                    INST_RC=$?\n"
        "                                    if [ \"$INST_RC\" -eq 0 ]; then\n"
        "                                        echo \"$url\" >> \"$SEED_MARK\" 2>/dev/null || true\n"
        "                                        set_status \"$url\" \"ok\" \"installed\"\n"
        "                                        log \"Installed APKM: $FNAME ($APK_CNT splits)\"\n"
        "                                    else\n"
        "                                        pm install-abandon \"$SID\" >/dev/null 2>&1 || true\n"
        "                                        FAILED=$((FAILED + 1))\n"
        "                                        set_status \"$url\" \"failed\" \"apkm rc=$INST_RC\"\n"
        "                                        log \"ERROR pm install-commit $FNAME (rc=$INST_RC): $INST_OUT\"\n"
        "                                    fi\n"
        "                                else\n"
        "                                    [ -n \"$SID\" ] && pm install-abandon \"$SID\" >/dev/null 2>&1 || true\n"
        "                                    FAILED=$((FAILED + 1))\n"
        "                                    set_status \"$url\" \"failed\" \"apkm write failed\"\n"
        "                                    log \"ERROR pm install-write failed for $FNAME\"\n"
        "                                fi\n"
        "                                rm -rf \"$APKM_DIR\"\n"
        "                            fi\n"
        "                        else\n"
        "                            if save_to_downloads \"$TMP_FILE\" \"$FNAME\" \"$url\"; then\n"
        "                                set_status \"$url\" \"ok\" \"saved to Downloads\"\n"
        "                            else\n"
        "                                FAILED=$((FAILED + 1))\n"
        "                                set_status \"$url\" \"failed\" \"save failed\"\n"
        "                            fi\n"
        "                        fi\n"
        "                        ;;\n"
        "                    *.zip|*.ZIP)\n"
        "                        IS_MOD=1\n"
        "                        if [ -x \"$BB\" ] && \"$BB\" --list 2>/dev/null | grep -qx unzip; then\n"
        "                            \"$BB\" unzip -l \"$TMP_FILE\" 2>/dev/null | awk '{print $4}' | grep -qx 'module.prop' || IS_MOD=0\n"
        "                        fi\n"
        "                        if [ \"$IS_MOD\" -eq 1 ]; then\n"
        "                            set_status \"$url\" \"installing\" \"installing module\"\n"
        "                            INST_OUT=\"$(\"$MAGISK\" --install-module \"$TMP_FILE\" 2>&1)\"\n"
        "                            INST_RC=$?\n"
        "                            if [ \"$INST_RC\" -eq 0 ]; then\n"
        "                                echo \"$url\" >> \"$SEED_MARK\" 2>/dev/null || true\n"
        "                                INSTALLED=$((INSTALLED + 1))\n"
        "                                set_status \"$url\" \"ok\" \"installed\"\n"
        "                                log \"Installed module: $FNAME\"\n"
        "                            else\n"
        "                                FAILED=$((FAILED + 1))\n"
        "                                set_status \"$url\" \"failed\" \"module rc=$INST_RC\"\n"
        "                                log \"ERROR magisk --install-module $FNAME (rc=$INST_RC): $(echo \"$INST_OUT\" | tail -n 5 | tr '\\n' ' ')\"\n"
        "                            fi\n"
        "                        else\n"
        "                            log \"Not a Magisk module (missing module.prop); saving $FNAME to Downloads\"\n"
        "                            if save_to_downloads \"$TMP_FILE\" \"$FNAME\" \"$url\"; then\n"
        "                                set_status \"$url\" \"ok\" \"saved to Downloads\"\n"
        "                            else\n"
        "                                FAILED=$((FAILED + 1))\n"
        "                                set_status \"$url\" \"failed\" \"save failed\"\n"
        "                            fi\n"
        "                        fi\n"
        "                        ;;\n"
        "                    *)\n"
        "                        if save_to_downloads \"$TMP_FILE\" \"$FNAME\" \"$url\"; then\n"
        "                            set_status \"$url\" \"ok\" \"saved to Downloads\"\n"
        "                        else\n"
        "                            FAILED=$((FAILED + 1))\n"
        "                            set_status \"$url\" \"failed\" \"save failed\"\n"
        "                        fi\n"
        "                        ;;\n"
        "                esac\n"
        "            else\n"
        "                FAILED=$((FAILED + 1))\n"
        "                set_status \"$url\" \"failed\" \"download rc=$CURL_RC\"\n"
        "                log \"ERROR curl $FNAME (rc=$CURL_RC): $CURL_ERR\"\n"
        "            fi\n"
        "            rm -f \"$TMP_FILE\"\n"
        "        done\n"
        "        [ \"$FAILED\" -eq 0 ] && break\n"
        "        PASS=$((PASS + 1))\n"
        "    done\n\n"
        "    rm -f \"$CA_PEM\"\n"
        "    log \"--- jio_persist done (installed=$INSTALLED, failed=$FAILED) ---\"\n"
        "    if [ \"$INSTALLED\" -gt 0 ] && [ ! -f /data/adb/.jio_auto_rebooted ]; then\n"
        "        touch /data/adb/.jio_auto_rebooted\n"
        "        log \"Triggering one-time auto-reboot to activate installed modules.\"\n"
        "        sync\n"
        "        reboot\n"
        "    fi\n"
        "else\n"
        "    log \"Skipped sync: urls=$([ -n \"$(echo $MODULE_URLS)\" ] && echo yes || echo no) curl=$([ -x \"$CURL\" ] && echo yes || echo no) magisk=$([ -x \"$MAGISK\" ] && echo yes || echo no)\"\n"
        "fi\n"
        "exit 0\n"
    )


def _ensure_magisk_env(
    cfg: ToolkitConfig,
    serial: str,
    info: dict,
    log: Callable[[str], None],
    module_urls: Optional[List[str]] = None,
) -> None:
    """Populate /data/adb/magisk headlessly so magisk --install-module works without opening Magisk UI."""
    rc_chk, out_chk, _ = root_shell(
        serial,
        "[ -x /data/adb/magisk/busybox ] && [ -f /data/adb/magisk/util_functions.sh ] && echo READY || echo MISSING",
        timeout=15,
    )
    if rc_chk == 0 and "READY" in out_chk:
        return
    if not cfg.magisk_apk.exists():
        raise RuntimeError(f"Missing {cfg.magisk_apk}")
    log("Populating /data/adb/magisk headlessly from Magisk.apk...")
    abi = str(info.get("ABI", "armeabi-v7a"))
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        _extract_magisk_assets(cfg.magisk_apk, abi, tdir)

        # Prepare overlay.d persistence files (survives hard factory reset)
        persist_rc = (
            "on late-fs\n"
            "    exec u:r:magisk:s0 -- /system/bin/sh -c \"mount -o bind /debug_ramdisk/bootanimation.zip /system/media/bootanimation.zip; mount -o bind /debug_ramdisk/empty /vendor/etc/bootvideo; mount -o bind /debug_ramdisk/empty /vendor/etc/bootvideo.zip; chcon u:object_r:system_file:s0 /system/media/bootanimation.zip /vendor/etc/bootvideo /vendor/etc/bootvideo.zip\"\n"
            "    setprop persist.sys.bootvideo 0\n"
            "    setprop persist.vendor.media.bootvideo 0\n"
            "    setprop service.bootvideo.exit 1\n\n"
            "on property:sys.boot_completed=1\n"
            "    start jio_persist\n"
            "    start jio_linkmgr\n\n"
            "service jio_persist /system/bin/sh ${MAGISKTMP}/jio_persist.sh\n"
            "    class late_start\n"
            "    user root\n"
            "    group root\n"
            "    seclabel u:r:magisk:s0\n"
            "    oneshot\n"
            "    disabled\n\n"
            "service jio_linkmgr /system/bin/sh ${MAGISKTMP}/jio_persist.sh --httpd\n"
            "    class late_start\n"
            "    user root\n"
            "    group root\n"
            "    seclabel u:r:magisk:s0\n"
            "    oneshot\n"
            "    disabled\n"
        )
        persist_sh = _build_persist_sh(module_urls)
        (tdir / "init.jio_persist.rc").write_bytes(persist_rc.encode("utf-8"))
        (tdir / "jio_persist.sh").write_bytes(persist_sh.encode("utf-8"))
        (tdir / "empty").write_bytes(b"")
        assets_dir = pathlib.Path(__file__).resolve().parent.parent / "assets"
        bootanim_src = assets_dir / "bootanimation.zip"
        if bootanim_src.exists():
            shutil.copy2(bootanim_src, tdir / "bootanimation.zip")
        curl_src = assets_dir / "curl-armhf"
        if curl_src.exists():
            shutil.copy2(curl_src, tdir / "curl")
        root_shell(serial, "rm -rf /data/local/tmp/_magisk_env && mkdir -p /data/local/tmp/_magisk_env && chmod 777 /data/local/tmp/_magisk_env", timeout=15)
        for item in tdir.iterdir():
            rc_p, out_p, err_p = run(["adb", "-s", serial, "push", str(item), f"/data/local/tmp/_magisk_env/{item.name}"], timeout=30)
            if rc_p != 0:
                raise RuntimeError(f"Failed pushing {item.name}: {err_p or out_p}")
        setup_cmd = (
            "mkdir -p /data/adb/magisk /data/adb/modules /data/adb/post-fs-data.d /data/adb/service.d && "
            "cp -af /data/local/tmp/_magisk_env/* /data/adb/magisk/ && "
            "chown -R 0:0 /data/adb/magisk && chmod 755 /data/adb/magisk/* && "
            "rm -rf /data/local/tmp/_magisk_env && "
            "[ -x /data/adb/magisk/busybox ] && [ -f /data/adb/magisk/util_functions.sh ] && echo ENV_OK"
        )
        rc_s, out_s, err_s = root_shell(serial, setup_cmd, timeout=30)
        if rc_s != 0 or "ENV_OK" not in out_s:
            raise RuntimeError(f"Failed populating /data/adb/magisk: {err_s or out_s}")
    log("/data/adb/magisk populated headlessly.")


def _run_root_resilient(
    serial: str,
    script: str,
    work_dir: str,
    tag: str,
    timeout: int = 120,
) -> tuple:
    """Run a heavy root script detached so brief Wi-Fi ADB drops (rc=255) don't abort it."""
    sh_path = f"{work_dir}/_{tag}.sh"
    log_path = f"{work_dir}/_{tag}.log"
    done_path = f"{work_dir}/_{tag}.done"
    b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    launch = (
        f"rm -f {done_path} {log_path} && "
        f"echo {b64} | base64 -d > {sh_path} && chmod 755 {sh_path} && "
        f"setsid sh -c 'nice -n 10 sh {sh_path} > {log_path} 2>&1; echo $? > {done_path}' "
        f"</dev/null >/dev/null 2>&1 &"
    )
    rc_l, out_l, err_l = root_shell(serial, launch, timeout=20)
    if rc_l != 0:
        return rc_l, (err_l or out_l)

    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(3)
        try:
            rc_d, out_d, _ = root_shell(serial, f"cat {done_path} 2>/dev/null || echo RUNNING", timeout=15)
        except Exception:
            if ":" in serial:
                adb_connect(serial)
            continue
        if rc_d == 255 and ":" in serial:
            adb_connect(serial)
            continue
        val = (out_d or "").strip()
        if rc_d == 0 and val and val != "RUNNING":
            try:
                exit_rc = int(val.splitlines()[-1].strip())
            except ValueError:
                exit_rc = 1
            _, out_log, _ = root_shell(serial, f"cat {log_path} 2>/dev/null", timeout=20)
            return exit_rc, (out_log or "").strip()

    _, out_log, _ = root_shell(serial, f"cat {log_path} 2>/dev/null", timeout=20)
    return 124, (out_log or f"Timed out after {timeout}s").strip()


def stage3_patch_and_flash_magisk(
    cfg: ToolkitConfig,
    serial: str,
    log: Callable[[str], None],
    module_urls: Optional[List[str]] = None,
) -> dict:
    info = probe_device(serial)
    if not info.get("ok"):
        raise RuntimeError(f"Device {serial} not reachable.")
    if not info.get("unlocked"):
        raise RuntimeError("SAFETY BLOCK: Step 4 requires an unlocked bootloader (orange).")
    if not info.get("permissive"):
        log("WARNING: SELinux is Enforcing; Magisk will patch SELinux policies at boot.")
    if not cfg.magisk_apk.exists():
        raise RuntimeError(f"Missing {cfg.magisk_apk}")

    _ensure_root_available(cfg, serial, info, log)
    part = _boot_part_name(info)
    bak_dir = cfg.backups_dir / _backup_key(info)
    stock_boot = bak_dir / f"{part}.img"
    if not stock_boot.exists() or stock_boot.read_bytes()[:8] != b"ANDROID!":
        raise RuntimeError(f"SAFETY BLOCK: Valid stock backup {stock_boot} not found. Run Step 3 (Backup Stock Boot) first.")

    abi = str(info.get("ABI", "armeabi-v7a"))
    lib_abi = "arm64-v8a" if "arm64" in abi else "armeabi-v7a"
    log(f"Patching {part}.img headlessly with Magisk ({lib_abi}, KEEPVERITY=true)...")

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)
        _extract_magisk_assets(cfg.magisk_apk, abi, tdir)

        # Prepare overlay.d persistence files (survives hard factory reset)
        persist_rc = (
            "on late-fs\n"
            "    exec u:r:magisk:s0 -- /system/bin/sh -c \"mount -o bind /debug_ramdisk/bootanimation.zip /system/media/bootanimation.zip; mount -o bind /debug_ramdisk/empty /vendor/etc/bootvideo; mount -o bind /debug_ramdisk/empty /vendor/etc/bootvideo.zip; chcon u:object_r:system_file:s0 /system/media/bootanimation.zip /vendor/etc/bootvideo /vendor/etc/bootvideo.zip\"\n"
            "    setprop persist.sys.bootvideo 0\n"
            "    setprop persist.vendor.media.bootvideo 0\n"
            "    setprop service.bootvideo.exit 1\n\n"
            "on property:sys.boot_completed=1\n"
            "    start jio_persist\n"
            "    start jio_linkmgr\n\n"
            "service jio_persist /system/bin/sh ${MAGISKTMP}/jio_persist.sh\n"
            "    class late_start\n"
            "    user root\n"
            "    group root\n"
            "    seclabel u:r:magisk:s0\n"
            "    oneshot\n"
            "    disabled\n\n"
            "service jio_linkmgr /system/bin/sh ${MAGISKTMP}/jio_persist.sh --httpd\n"
            "    class late_start\n"
            "    user root\n"
            "    group root\n"
            "    seclabel u:r:magisk:s0\n"
            "    oneshot\n"
            "    disabled\n"
        )
        persist_sh = _build_persist_sh(module_urls)
        (tdir / "init.jio_persist.rc").write_bytes(persist_rc.encode("utf-8"))
        (tdir / "jio_persist.sh").write_bytes(persist_sh.encode("utf-8"))
        (tdir / "empty").write_bytes(b"")
        assets_dir = pathlib.Path(__file__).resolve().parent.parent / "assets"
        bootanim_src = assets_dir / "bootanimation.zip"
        if bootanim_src.exists():
            shutil.copy2(bootanim_src, tdir / "bootanimation.zip")
        curl_src = assets_dir / "curl-armhf"
        if curl_src.exists():
            shutil.copy2(curl_src, tdir / "curl")

        root_shell(serial, "rm -rf /data/local/tmp/_magisk_patch && mkdir -p /data/local/tmp/_magisk_patch && chmod 777 /data/local/tmp/_magisk_patch", timeout=15)
        for item in tdir.iterdir():
            rc_p, out_p, err_p = run(["adb", "-s", serial, "push", str(item), f"/data/local/tmp/_magisk_patch/{item.name}"], timeout=30)
            if rc_p != 0:
                raise RuntimeError(f"Failed pushing {item.name}: {err_p or out_p}")

        rc_b, out_b = adb_push_with_progress(serial, stock_boot, "/data/local/tmp/_magisk_patch/input_boot.img", log_fn=log)
        if rc_b != 0:
            raise RuntimeError(f"Failed pushing input_boot.img: {out_b}")

        overlay_cmd = (
            "cd /data/local/tmp/_magisk_patch && chmod 755 * && "
            "rm -rf ov && mkdir -p ov && cd ov && "
            "../magiskboot unpack ../input_boot.img && "
            "../magiskboot cpio ramdisk.cpio "
            "\"mkdir 0750 overlay.d\" "
            "\"mkdir 0750 overlay.d/sbin\" "
            "\"add 0750 overlay.d/init.jio_persist.rc ../init.jio_persist.rc\" "
            "\"add 0750 overlay.d/sbin/jio_persist.sh ../jio_persist.sh\" "
            "\"add 0644 overlay.d/sbin/empty ../empty\" "
            "\"add 0755 overlay.d/sbin/curl ../curl\" "
            "\"add 0755 overlay.d/sbin/busybox ../busybox\" "
            "\"add 0644 overlay.d/sbin/util_functions.sh ../util_functions.sh\" "
            "\"add 0644 overlay.d/sbin/bootanimation.zip ../bootanimation.zip\" && "
            "../magiskboot repack ../input_boot.img && "
            "mv -f new-boot.img ../input_boot.img && "
            "rm -rf /data/local/tmp/_magisk_patch/ov"
        )
        rc_ov, out_ov = _run_root_resilient(serial, overlay_cmd, "/data/local/tmp/_magisk_patch", "overlay", timeout=120)
        if rc_ov != 0:
            raise RuntimeError(f"Failed injecting overlay.d into input_boot.img (rc={rc_ov}): {out_ov}")

        patch_cmd = (
            "cd /data/local/tmp/_magisk_patch && chmod 755 * && "
            "KEEPVERITY=true KEEPFORCEENCRYPT=true PATCHVBMETAFLAG=false RECOVERYMODE=false "
            "sh boot_patch.sh /data/local/tmp/_magisk_patch/input_boot.img && "
            "[ -s /data/local/tmp/_magisk_patch/new-boot.img ]"
        )
        rc_m, msg_m = _run_root_resilient(serial, patch_cmd, "/data/local/tmp/_magisk_patch", "bootpatch", timeout=150)
        if msg_m:
            log(msg_m)
        if rc_m != 0:
            raise RuntimeError(f"Magisk boot_patch.sh failed (rc={rc_m}): {msg_m}")

        patched_local = bak_dir / f"{part}_magisk.img"
        rc_pull, out_pull, err_pull = run(["adb", "-s", serial, "pull", "/data/local/tmp/_magisk_patch/new-boot.img", str(patched_local)], timeout=90)
        if rc_pull != 0 or not patched_local.exists() or patched_local.read_bytes()[:8] != b"ANDROID!":
            raise RuntimeError(f"Failed pulling valid new-boot.img: {err_pull or out_pull}")

        want_md5 = _md5_file(patched_local)
        log(f"Flashing {part} with MD5 readback verify (want={want_md5})...")
        flash_cmd = (
            f"dd if=/data/local/tmp/_magisk_patch/new-boot.img of=/dev/block/by-name/{part} bs=4096 conv=fsync 2>/dev/null && sync && "
            f"got=$(head -c {patched_local.stat().st_size} /dev/block/by-name/{part} | md5sum | cut -d' ' -f1) && "
            f"echo \"READBACK_MD5=$got\" && [ \"$got\" = \"{want_md5}\" ]"
        )
        rc_f, out_f, err_f = root_shell(serial, flash_cmd, timeout=120)
        root_shell(serial, "rm -rf /data/local/tmp/_magisk_patch", timeout=15)
        log(out_f or err_f)
        if rc_f != 0:
            hw = str(info.get("SERIAL", "") or "").strip()
            if not info.get("permissive") and hw:
                log(f"Direct dd blocked by SELinux=Enforcing; falling back to fastbootd flash for {part} (connect USB OTG)...")
                run(["adb", "-s", serial, "reboot", "fastboot"], timeout=20)
                fb_ok = False
                for _ in range(45):
                    _, fb_out, _ = run(["fastboot", "devices"], timeout=5)
                    if any(ln.split()[0] == hw for ln in fb_out.splitlines() if ln.strip()):
                        fb_ok = True
                        break
                    time.sleep(2)
                if not fb_ok:
                    raise RuntimeError(f"Device {hw} did not appear in fastbootd. Connect USB OTG and retry.")
                rc_fb, out_fb, err_fb = run(["fastboot", "-s", hw, "flash", part, str(patched_local)], timeout=120)
                log("\n".join(x for x in (out_fb, err_fb) if x))
                if rc_fb != 0:
                    raise RuntimeError(f"fastboot flash {part} failed: {err_fb or out_fb}")
                run(["fastboot", "-s", hw, "reboot"], timeout=20)
            else:
                raise RuntimeError(f"Magisk boot flash/verify failed: {err_f or out_f}")

    log("Installing Magisk Manager APK...")
    run(["adb", "-s", serial, "install", "-r", "-d", str(cfg.magisk_apk)], timeout=90)
    _flash_adaptive_bootlogo(cfg, serial, info, bak_dir, log)
    _dismiss_fti(serial, log)

    log("Rebooting STB into Magisk-rooted boot...")
    run(["adb", "-s", serial, "reboot"], timeout=15)
    time.sleep(20)
    if _wait_device(serial, log, timeout_s=150) != "device":
        hw = str(info.get("SERIAL", "") or "").strip()
        if hw and _wait_device(hw, log, timeout_s=30) == "device":
            serial = hw
        else:
            raise RuntimeError("Device did not return authorized on ADB after Magisk boot reboot.")
    after = probe_device(serial)
    if after.get("has_magisk"):
        _ensure_magisk_env(cfg, serial, after, log, module_urls=module_urls)
        log("Triggering background module sync (logs: /data/adb/jio_persist.log)...")
        root_shell(
            serial,
            "[ -x /debug_ramdisk/jio_persist.sh ] && nohup /system/bin/sh /debug_ramdisk/jio_persist.sh --sync-only >/dev/null 2>&1 &",
            timeout=15,
        )
    log(f"Step 4 complete: has_magisk={after.get('has_magisk')}, magisk_ver={after.get('MAGISK_VER')}")
    return {"status": "ok", "info": after}


def disable_all_modules(serial: str, log: Callable[[str], None]) -> dict:
    log("Disabling/removing all Magisk modules (magisk --remove-modules)...")
    rc, out, err = root_shell(serial, "PATH=/debug_ramdisk:/sbin:$PATH magisk --remove-modules", timeout=30)
    log(out or err or "Modules removal triggered.")
    if rc != 0:
        raise RuntimeError(f"magisk --remove-modules failed: {err or out}")
    return {"status": "ok"}


def restore_stock_boot(cfg: ToolkitConfig, serial: str, log: Callable[[str], None]) -> dict:
    info = probe_device(serial)
    if not info.get("ok"):
        raise RuntimeError(f"Device {serial} not reachable.")
    _ensure_root_available(cfg, serial, info, log)
    part = _boot_part_name(info)
    bak_dir = cfg.backups_dir / _backup_key(info)
    stock_boot = bak_dir / f"{part}.img"
    if not stock_boot.exists() or stock_boot.read_bytes()[:8] != b"ANDROID!":
        raise RuntimeError(f"Stock backup not found: {stock_boot}")

    log("Removing all Magisk modules & /data/adb state (without triggering premature reboot)...")
    root_shell(
        serial,
        "rm -rf /data/adb/modules* /data/adb/magisk* /data/adb/post-fs-data.d/* /data/adb/service.d/* /cache/.ojtk_boot_count 2>/dev/null || true; "
        "pm uninstall com.topjohnwu.magisk 2>/dev/null || true; "
        "pm enable com.jiostb.fti 2>/dev/null || true; "
        "pm enable com.jio.universalsetup 2>/dev/null || true",
        timeout=45,
    )

    stock_bmp = bak_dir / "bootup.bmp"
    if stock_bmp.exists():
        log("Restoring stock bootup.bmp to /mnt/vendor/odm_ext/logo_files/bootup.bmp...")
        run(["adb", "-s", serial, "push", str(stock_bmp), "/data/local/tmp/_restore_bootup.bmp"], timeout=30)
        root_shell(
            serial,
            "mount -o rw,remount /mnt/vendor/odm_ext && "
            "mkdir -p /mnt/vendor/odm_ext/logo_files && "
            "cp /data/local/tmp/_restore_bootup.bmp /mnt/vendor/odm_ext/logo_files/bootup.bmp && "
            "chmod 644 /mnt/vendor/odm_ext/logo_files/bootup.bmp && "
            "rm -f /data/local/tmp/_restore_bootup.bmp && sync && "
            "mount -o ro,remount /mnt/vendor/odm_ext",
            timeout=30,
        )

    stock_logo = bak_dir / "logo.img"
    if stock_logo.exists():
        log("Restoring stock logo.img partition...")
        run(["adb", "-s", serial, "push", str(stock_logo), "/data/local/tmp/_restore_logo.img"], timeout=45)
        root_shell(
            serial,
            "LBLK=/dev/block/by-name/logo; [ -e \"$LBLK\" ] || LBLK=$(find /dev/block -name 'logo' 2>/dev/null | head -n 1); "
            "[ -n \"$LBLK\" ] && dd if=/data/local/tmp/_restore_logo.img of=\"$LBLK\" bs=1048576 2>/dev/null; "
            "rm -f /data/local/tmp/_restore_logo.img; sync",
            timeout=45,
        )

    want_md5 = _md5_file(stock_boot)
    log(f"Restoring stock {part} from {stock_boot.name} (md5={want_md5})...")
    rc_p, out_p = adb_push_with_progress(serial, stock_boot, "/data/local/tmp/_restore_boot.img", log_fn=log)
    if rc_p != 0:
        raise RuntimeError(f"Failed pushing stock boot: {out_p}")
    cmd = (
        f"BLK=/dev/block/by-name/{part}; "
        f"[ -e \"$BLK\" ] || BLK=$(find /dev/block -name '{part}' 2>/dev/null | head -n 1); "
        f"dd if=/data/local/tmp/_restore_boot.img of=\"$BLK\" bs=4096 conv=fsync 2>/dev/null && sync && "
        f"got=$(head -c {stock_boot.stat().st_size} \"$BLK\" | md5sum | cut -d' ' -f1) && "
        f"rm -f /data/local/tmp/_restore_boot.img && [ \"$got\" = \"{want_md5}\" ]"
    )
    rc_f, out_f, err_f = root_shell(serial, cmd, timeout=120)
    if rc_f != 0:
        raise RuntimeError(f"Stock boot restore failed: {err_f or out_f}")
    log("Full stock revert complete (modules removed, bootlogo + stock boot restored). Rebooting...")
    run(["adb", "-s", serial, "reboot"], timeout=15)
    return {"status": "ok", "md5": want_md5}
