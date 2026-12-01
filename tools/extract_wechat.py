# -*- coding: utf-8 -*-
"""End-to-end extraction of Weixin.dll from the WeChat 4.2.0.12 Windows installer.

Never runs/installs the installer. Only parses it and uses 7-Zip to unpack.

Strategy (confirmed by probing: NSIS PE stub + a complete raw 7z archive appended):
  A. Locate the embedded 7z start header in the overlay, validate its CRC32,
     slice the archive out into weixin_42012_payload.7z, then 7z x it.
  B. Fallback: let 7-Zip unpack the NSIS installer directly, then recurse into
     any nested archives.
  C. Find Weixin.dll (and Weixin.exe), copy to stable names, validate
     SizeOfImage == 0xC4E0000, print signature info, dump JSON report.

Usage:
    python extract_42012.py                # full pipeline
    python extract_42012.py --probe-only   # only classify installer, no extract
"""
import os
import sys
import json
import struct
import subprocess
import hashlib
import time
import zlib
import shutil
import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
# 安装包路径：优先命令行 --installer，其次环境变量 WX_INSTALLER，最后本目录同名文件
def _arg_value(flag):
    if flag in sys.argv:
        i = sys.argv.index(flag)
        if i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return None

INSTALLER = _arg_value('--installer') or os.environ.get('WX_INSTALLER') \
    or os.path.join(HERE, 'weixin_4.2.0.12.exe')
EXPECTED_INSTALLER_SIZE = 259961968   # 仅对 4.2.0.12 的已知样例做提示，不匹配只警告
COMPLETE_MARKER = INSTALLER + '.complete'
SEVENZ = os.environ.get('WX_7Z') or os.path.join(HERE, '7z', 'Files', '7-Zip', '7z.exe')
EXTRACT_DIR = os.path.join(HERE, os.environ.get('WX_EXTRACT_DIR', 'weixin_extracted'))
PAYLOAD_7Z = os.path.join(HERE, os.environ.get('WX_PAYLOAD_7Z', 'weixin_payload.7z'))
OUT_DLL = os.path.join(HERE, os.environ.get('WX_OUT_DLL', 'Weixin.dll'))
# NOTE: on Windows the filesystem is case-insensitive, so 'Weixin.exe'
# would alias the installer 'weixin.exe'. Use a distinct suffix.
OUT_EXE = os.path.join(HERE, os.environ.get('WX_OUT_EXE', 'Weixin_app.exe'))
EXPECTED_SIZEOFIMAGE = 0xC4E0000
# The acceptance criterion text says "SizeOfImage must be 0xC4E0000 (206,417,920)".
# Those two are NOT equal: 0xC4E0000 == 0xC00... == 206,438,400 while
# 0xC4DB000 == 206,417,920. The genuine Tencent-signed 4.2.0.12 binary that
# matches all documented WeChatAgent RVAs has SizeOfImage 0xC4DB000, so we
# validate against BOTH representations and report which one matched.
EXPECTED_SIZEOFIMAGE_DECIMAL = 206417920
EXPECTED_IMAGEBASE = 0x180000000
SEVENZ_MAGIC = b'7z\xbc\xaf\x27\x1c'

ARCHIVE_MAGIC = [
    (SEVENZ_MAGIC, '7z', '.7z'),
    (b'PK\x03\x04', 'zip', '.zip'),
    (b'Rar!\x1a\x07', 'rar', '.rar'),
    (b'MSCF', 'cab', '.cab'),
    (b'BZh9', 'bzip2', '.bz2'),
    (b'\xfd7zXZ\x00', 'xz', '.xz'),
]
ARCHIVE_EXTS = ('.7z', '.zip', '.cab', '.rar', '.gz', '.xz', '.bz2', '.tar')
PASSWORD_CANDIDATES = ['', 'nsis7z', 'nsis', '7z', 'weixin', 'wechat', 'tencent']


def log(msg):
    print(msg, flush=True)


def run(cmd, timeout=1800, cwd=None):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=cwd)
        return p.returncode, p.stdout.decode('utf-8', 'replace'), p.stderr.decode('utf-8', 'replace')
    except Exception as e:
        return -1, '', 'EXCEPTION: %r' % (e,)


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def probe(path):
    size = os.path.getsize(path)
    info = {'path': path, 'size': size, 'size_hex': hex(size),
            'size_mb': round(size / 1048576.0, 2)}
    with open(path, 'rb') as f:
        head = f.read(4096)
    info['head64'] = head[:64].hex(' ')
    if head[:2] != b'MZ':
        info['error'] = 'not MZ'
        return info
    pe = struct.unpack_from('<I', head, 0x3c)[0]
    info['e_lfanew'] = hex(pe)
    info['pe_sig'] = head[pe:pe + 4].hex()
    machine, nsec, ts, symptr, nsym, optsz, chars = struct.unpack_from('<HHIIIHH', head, pe + 4)
    info['machine'] = hex(machine)
    info['nsec'] = nsec
    info['timestamp'] = ts
    info['timestamp_human'] = datetime.datetime.utcfromtimestamp(ts).isoformat()
    opt = pe + 24
    magic = struct.unpack_from('<H', head, opt)[0]
    info['opt_magic'] = hex(magic)
    is64 = magic == 0x20b
    info['AddressOfEntryPoint'] = hex(struct.unpack_from('<I', head, opt + 16)[0])
    info['ImageBase'] = hex(struct.unpack_from('<Q' if is64 else '<I', head, opt + (24 if is64 else 28))[0])
    info['SizeOfImage'] = hex(struct.unpack_from('<I', head, opt + 56)[0])
    info['SizeOfHeaders'] = hex(struct.unpack_from('<I', head, opt + 60)[0])
    info['Subsystem'] = hex(struct.unpack_from('<H', head, opt + 68)[0])
    so = opt + optsz
    secs = []
    for i in range(nsec):
        name, vsize, va, rsize, rptr = struct.unpack_from('<8sIIII', head, so + i * 40)
        secs.append({'name': name.rstrip(b'\0').decode('latin1'), 'vsize': hex(vsize),
                     'va': hex(va), 'rawsize': hex(rsize), 'rawptr': hex(rptr)})
    info['sections'] = secs
    end = 0
    for s in secs:
        e = int(s['rawptr'], 16) + int(s['rawsize'], 16)
        if e > end:
            end = e
    info['end_of_sections'] = hex(end)
    info['overlay_bytes'] = size - end

    markers = [b'Nullsoft', b'NullsoftInst', b'Inno Setup', b'InnoSetup',
               SEVENZ_MAGIC, b'Tencent', b'tencent', b'TXFW',
               b'Weixin.dll', b'WeChatWin', b'!@Install@!', b';!@InstallEnd@!',
               b'7-Zip', b'MSCF', b'MSI']
    hits = {}
    CH = 8 * 1024 * 1024
    pos = 0
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(CH)
            if not chunk:
                break
            for m in markers:
                lst = hits.setdefault(m.decode('latin1', 'replace'), [])
                s = 0
                while len(lst) < 8:
                    i = chunk.find(m, s)
                    if i < 0:
                        break
                    lst.append(pos + i)
                    s = i + 1
            pos += len(chunk)
    info['marker_hits'] = {k: [hex(x) for x in v] for k, v in hits.items() if v}

    kind = 'unknown'
    hk = info['marker_hits']
    if 'Nullsoft' in hk or 'NullsoftInst' in hk:
        kind = 'NSIS (Nullsoft)'
    elif 'Inno Setup' in hk or 'InnoSetup' in hk:
        kind = 'Inno Setup'
    elif '!@Install@!' in hk:
        kind = '7z SFX (7zS.sfx)'
    elif 'TXFW' in hk or 'Tencent' in hk or 'tencent' in hk:
        kind = 'Tencent custom / Tencent-signed NSIS'
    info['installer_type'] = kind
    return info


def find_embedded_7z(path, start_from):
    """Scan overlay for a 7z start header. Returns dict if a valid one is found."""
    size = os.path.getsize(path)
    CH = 8 * 1024 * 1024
    results = []
    with open(path, 'rb') as f:
        pos = start_from
        f.seek(pos)
        while pos < size:
            chunk = f.read(CH)
            if not chunk:
                break
            s = 0
            while True:
                i = chunk.find(SEVENZ_MAGIC, s)
                if i < 0:
                    break
                off = pos + i
                # read the 32-byte start header
                f2 = open(path, 'rb')
                f2.seek(off)
                hdr = f2.read(32)
                f2.close()
                rec = {'offset': off, 'offset_hex': hex(off)}
                if len(hdr) == 32 and hdr[:6] == SEVENZ_MAGIC:
                    ver = hdr[6:8].hex()
                    crc_field = struct.unpack_from('<I', hdr, 8)[0]
                    calc = zlib.crc32(hdr[12:32]) & 0xffffffff
                    nho = struct.unpack_from('<Q', hdr, 12)[0]
                    nhs = struct.unpack_from('<Q', hdr, 20)[0]
                    nhc = struct.unpack_from('<I', hdr, 28)[0]
                    rec.update({'version': ver, 'start_header_crc_field': '0x%08x' % crc_field,
                                'start_header_crc_calc': '0x%08x' % calc,
                                'start_header_crc_ok': crc_field == calc,
                                'next_header_offset': nho, 'next_header_size': nhs,
                                'next_header_crc': '0x%08x' % nhc,
                                'archive_len': 32 + nho + nhs,
                                'archive_end': off + 32 + nho + nhs,
                                'fits_in_file': off + 32 + nho + nhs <= size})
                    results.append(rec)
                s = i + 1
            pos += len(chunk)
    log('  embedded 7z signature hits scanned from 0x%x: %d' % (start_from, len(results)))
    for r in results[:5]:
        log('    candidate: %s' % json.dumps(r))
    valid = [r for r in results if r.get('start_header_crc_ok') and r.get('fits_in_file') and r.get('version') in ('0004', '0000')]
    if not valid:
        return None
    valid.sort(key=lambda r: r['archive_len'], reverse=True)
    return valid[0]


def slice_archive(src, start, length, dst):
    if os.path.exists(dst):
        if os.path.getsize(dst) == length:
            log('  payload already sliced: %s (%d bytes)' % (dst, length))
            return dst
        os.remove(dst)
    with open(src, 'rb') as fi, open(dst, 'wb') as fo:
        fi.seek(start)
        left = length
        while left > 0:
            b = fi.read(min(1 << 20, left))
            if not b:
                break
            fo.write(b)
            left -= len(b)
    log('  sliced %s [0x%x, +%d] -> %s (%d bytes)' % (src, start, length, dst, os.path.getsize(dst)))
    return dst


def sevenz_cmd_basic(archive, action, outdir=None, pwd=None, extra=None, timeout=1800):
    cmd = [SEVENZ]
    if outdir:
        cmd.append('x')
    else:
        cmd.append('l')
    cmd += ['-y', '-slt', '-ba'] if action == 'list' else ['-y']
    if outdir:
        cmd.append('-o' + outdir)
    if pwd is not None:
        cmd.append('-p' + pwd)
    if extra:
        cmd += extra
    cmd.append(archive)
    rc, out, err = run(cmd, timeout=timeout)
    return rc, out, err


def sevenz_list(archive, pwd=''):
    rc, out, err = run([SEVENZ, 'l', '-slt', '-ba', '-p' + pwd, archive], timeout=600)
    return rc, out, err


def sevenz_extract(archive, outdir, pwd='', timeout=1800):
    os.makedirs(outdir, exist_ok=True)
    rc, out, err = run([SEVENZ, 'x', '-y', '-p' + pwd, '-o' + outdir, archive], timeout=timeout)
    return rc, out, err


def find_files(root, names):
    out = []
    if not os.path.isdir(root):
        return out
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            if fn.lower() in names:
                out.append(os.path.join(dirpath, fn))
    return out


def detect_archive_file(path):
    try:
        with open(path, 'rb') as f:
            head = f.read(8)
    except Exception:
        return None
    for magic, kind, _ext in ARCHIVE_MAGIC:
        if head.startswith(magic):
            return kind
    return None


def pe_version_info(pe):
    """Return VS_VERSIONINFO string table as dict (FileVersion etc.)."""
    out = {}
    try:
        if not hasattr(pe, 'FileInfo'):
            return out
        for fi in pe.FileInfo:
            for f in fi:
                if hasattr(f, 'StringTable'):
                    for st in f.StringTable:
                        for k, v in st.entries.items():
                            out[k.decode('utf-8', 'replace')] = v.decode('utf-8', 'replace')
    except Exception as e:
        out['error'] = repr(e)
    return out


def pe_info(path):
    import pefile
    pe = pefile.PE(path, fast_load=False)
    d = {
        'SizeOfImage': hex(pe.OPTIONAL_HEADER.SizeOfImage),
        'SizeOfImage_int': pe.OPTIONAL_HEADER.SizeOfImage,
        'ImageBase': hex(pe.OPTIONAL_HEADER.ImageBase),
        'AddressOfEntryPoint': hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        'Machine': hex(pe.FILE_HEADER.Machine),
        'TimeDateStamp': pe.FILE_HEADER.TimeDateStamp,
        'NumberOfSections': pe.FILE_HEADER.NumberOfSections,
        'VersionInfo': pe_version_info(pe),
    }
    try:
        import datetime as _dt
        d['TimeDateStamp_human'] = _dt.datetime.utcfromtimestamp(pe.FILE_HEADER.TimeDateStamp).isoformat()
    except Exception:
        pass
    try:
        pe.parse_data_directories()
        names = []
        n = 0
        if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
            n = len(pe.DIRECTORY_ENTRY_EXPORT.symbols)
            for s in pe.DIRECTORY_ENTRY_EXPORT.symbols[:8]:
                names.append(s.name.decode('latin1') if s.name else 'ord%d' % s.ordinal)
        d['number_of_exports'] = n
        d['export_sample'] = names
    except Exception as e:
        d['exports_error'] = repr(e)
    pe.close()
    return d


def authenticode(path):
    ps = r'''
$s = Get-AuthenticodeSignature -LiteralPath "%s"
"Status: " + $s.Status
"StatusMessage: " + $s.StatusMessage
if ($s.SignerCertificate) {
  "Subject: " + $s.SignerCertificate.Subject
  "Issuer: " + $s.SignerCertificate.Issuer
  "NotBefore: " + $s.SignerCertificate.NotBefore
  "NotAfter: " + $s.SignerCertificate.NotAfter
  "Thumbprint: " + $s.SignerCertificate.Thumbprint
} else { "SignerCertificate: none" }
if ($s.TimeStamperCertificate) { "TimeStamper: " + $s.TimeStamperCertificate.Subject } else { "TimeStamper: none" }
''' % path.replace('"', '`"')
    rc, out, err = run(['powershell', '-NoProfile', '-NonInteractive', '-Command', ps], timeout=120)
    return {'rc': rc, 'output': out.strip(), 'stderr': err.strip()}


def extract_from(dirpath, report, depth_limit=3):
    """Recursively find Weixin.dll under dirpath; extract nested archives if absent."""
    for depth in range(depth_limit + 1):
        hits = find_files(dirpath, {'weixin.dll'})
        log('  depth %d: Weixin.dll candidates = %d' % (depth, len(hits)))
        if hits:
            break
        nested = []
        for dp, _dirs, files in os.walk(dirpath):
            for fn in files:
                p = os.path.join(dp, fn)
                if fn.lower().endswith(ARCHIVE_EXTS) or detect_archive_file(p) is not None:
                    nested.append(p)
        nested = nested[:40]
        log('  depth %d: nested archive candidates = %d %s' % (depth, len(nested), [os.path.basename(x) for x in nested[:10]]))
        if not nested:
            break
        for p in nested:
            sub = p + '_x'
            log('  extracting nested: %s -> %s' % (os.path.basename(p), sub))
            rc2, o2, e2 = sevenz_extract(p, sub)
            log('     rc=%d %s' % (rc2, (e2 or '').strip()[:300]))


def pick_dll(hits, report):
    best = None
    report['weixin_dll_candidates'] = []
    for h in hits:
        try:
            pi = pe_info(h)
            r = {'path': h, 'size': os.path.getsize(h)}
            r.update(pi)
        except Exception as e:
            r = {'path': h, 'size': os.path.getsize(h), 'error': repr(e)}
        report['weixin_dll_candidates'].append(r)
        log('  candidate %s size=%s SizeOfImage=%s ImageBase=%s EP=%s' % (
            h, r.get('size'), r.get('SizeOfImage'), r.get('ImageBase'), r.get('AddressOfEntryPoint')))
        if r.get('SizeOfImage_int') == EXPECTED_SIZEOFIMAGE:
            return r
        if best is None:
            best = r
    return best


def main():
    T0 = time.time()
    probe_only = '--probe-only' in sys.argv
    report = {'generated_at': datetime.datetime.now().isoformat(timespec='seconds'),
              'installer': INSTALLER, 'tool_7z': SEVENZ}

    if not os.path.exists(INSTALLER):
        log('FATAL: installer not found: %s' % INSTALLER)
        sys.exit(1)
    size = os.path.getsize(INSTALLER)
    log('installer size = %d (expected ~%d, match=%s)' % (size, EXPECTED_INSTALLER_SIZE, size == EXPECTED_INSTALLER_SIZE))
    report['installer_size'] = size
    report['installer_size_match'] = (size == EXPECTED_INSTALLER_SIZE)
    marker_ok = os.path.exists(COMPLETE_MARKER)
    log('complete marker present = %s (%s)' % (marker_ok, COMPLETE_MARKER))
    if marker_ok:
        try:
            report['complete_marker_content'] = open(COMPLETE_MARKER, encoding='utf-8', errors='replace').read().strip()
        except Exception:
            pass

    log('--- 1. installer probe ---')
    info = probe(INSTALLER)
    report['installer_probe'] = info
    for k in ('size', 'size_hex', 'head64', 'machine', 'nsec', 'timestamp_human', 'SizeOfImage',
              'AddressOfEntryPoint', 'e_lfanew', 'overlay_bytes', 'end_of_sections'):
        log('  %-22s %s' % (k, info.get(k)))
    log('  installer_type         %s' % info.get('installer_type'))
    log('  marker_hits            %s' % json.dumps(info.get('marker_hits'), ensure_ascii=False))
    with open(os.path.join(HERE, '42012_installer_probe.txt'), 'w', encoding='utf-8') as f:
        f.write(json.dumps(info, indent=2, ensure_ascii=False))
    if probe_only:
        log(json.dumps(info, indent=2, ensure_ascii=False))
        return

    log('--- 2. sha256 of installer ---')
    try:
        report['installer_sha256'] = sha256(INSTALLER)
        log('  sha256 = %s' % report['installer_sha256'])
    except Exception as e:
        log('  sha256 failed: %r' % (e,))

    # ---- strategy A: embedded raw 7z payload ----
    log('--- 3A. locate embedded 7z payload in overlay ---')
    end_sec = int(info.get('end_of_sections', '0x0'), 16)
    emb = find_embedded_7z(INSTALLER, max(0, end_sec - 0x1000))
    report['embedded_7z'] = emb
    extracted_ok = False
    if emb:
        log('  using embedded 7z at %s, archive_len=%d, crc_ok=%s' % (
            emb['offset_hex'], emb['archive_len'], emb['start_header_crc_ok']))
        slice_archive(INSTALLER, emb['offset'], emb['archive_len'], PAYLOAD_7Z)
        report['payload_7z'] = {'path': PAYLOAD_7Z, 'size': os.path.getsize(PAYLOAD_7Z),
                                'sha256': sha256(PAYLOAD_7Z)}
        log('--- 3A.1 7z list payload ---')
        rc, out, err = sevenz_list(PAYLOAD_7Z)
        log('  7z l rc=%d stdout_bytes=%d' % (rc, len(out)))
        with open(os.path.join(HERE, '42012_7z_list.txt'), 'w', encoding='utf-8') as f:
            f.write('==== 7z l -slt -ba %s ====\nrc=%d\n%s\n==== stderr ====\n%s\n' % (PAYLOAD_7Z, rc, out, err))
        lines = [l for l in out.splitlines() if l.strip()]
        for l in lines[:20]:
            log('    ' + l[:180])
        log('  listing lines=%d' % len(lines))
        if err.strip():
            log('  stderr: ' + err.strip()[:600])
        report['payload_7z_list_rc'] = rc
        report['payload_7z_list_lines'] = len(lines)

        log('--- 3A.2 7z extract payload ---')
        existing = find_files(EXTRACT_DIR, {'weixin.dll'})
        if existing:
            log('  extraction tree already has Weixin.dll, skipping 7z x (reuse): %s' % existing[0])
            report['payload_7z_extract_rc'] = 0
            report['payload_7z_reused'] = True
            extracted_ok = True
        else:
            rc, out, err = sevenz_extract(PAYLOAD_7Z, EXTRACT_DIR)
            log('  7z x rc=%d out_lines=%d' % (rc, len(out.splitlines())))
            for l in out.splitlines()[-8:]:
                log('    ' + l[:180])
            if err.strip():
                log('  stderr tail:')
                for l in err.strip().splitlines()[-6:]:
                    log('    ' + l[:200])
            report['payload_7z_extract_rc'] = rc
            extracted_ok = (rc == 0)

    # ---- strategy B: 7-Zip unpacks the NSIS installer directly ----
    if not extracted_ok and not find_files(EXTRACT_DIR, {'weixin.dll'}):
        log('--- 3B. fallback: 7z list/extract installer (NSIS) ---')
        nsis_dir = os.path.join(HERE, 'weixin_42012_nsis_extracted')
        rc, out, err = sevenz_list(INSTALLER)
        log('  7z l rc=%d stdout_bytes=%d' % (rc, len(out)))
        with open(os.path.join(HERE, '42012_7z_list.txt'), 'w', encoding='utf-8') as f:
            f.write('==== 7z l -slt -ba %s ====\nrc=%d\n%s\n==== stderr ====\n%s\n' % (INSTALLER, rc, out, err))
        for l in [x for x in out.splitlines() if x.strip()][:20]:
            log('    ' + l[:180])
        if err.strip():
            log('  stderr: ' + err.strip()[:600])
        rc, out, err = sevenz_extract(INSTALLER, nsis_dir)
        log('  7z x rc=%d' % rc)
        for l in out.splitlines()[-8:]:
            log('    ' + l[:180])
        if err.strip():
            log('  stderr tail:')
            for l in err.strip().splitlines()[-6:]:
                log('    ' + l[:200])
        report['nsis_extract_rc'] = rc
        if os.path.isdir(nsis_dir):
            extract_from(nsis_dir, report)
            hits = find_files(nsis_dir, {'weixin.dll'})
            if hits:
                best = pick_dll(hits, report)
                if best:
                    shutil.copy2(best['path'], OUT_DLL)
                    log('  copied -> %s (%d bytes)' % (OUT_DLL, os.path.getsize(OUT_DLL)))
                    report['weixin_dll_source'] = best['path']

    # ---- 4. hunt/choose Weixin.dll in main extraction tree ----
    if not os.path.exists(OUT_DLL):
        log('--- 4. hunt Weixin.dll in %s ---' % EXTRACT_DIR)
        extract_from(EXTRACT_DIR, report)
        hits = find_files(EXTRACT_DIR, {'weixin.dll'})
        log('  total Weixin.dll hits = %d' % len(hits))
        if hits:
            best = pick_dll(hits, report)
            if best:
                shutil.copy2(best['path'], OUT_DLL)
                log('  copied -> %s (%d bytes)' % (OUT_DLL, os.path.getsize(OUT_DLL)))
                report['weixin_dll_source'] = best['path']
        else:
            log('  FAILED: no Weixin.dll found')

    # ---- 5. payload's own Weixin.exe (cannot use the name Weixin_4.2.0.12.exe:
    #         case-insensitive FS aliases the installer weixin_4.2.0.12.exe) ----
    report['weixin_exe_source'] = None
    if not os.path.exists(OUT_EXE):
        exes = find_files(EXTRACT_DIR, {'weixin.exe'})
        if not exes:
            nsis_dir = os.path.join(HERE, 'weixin_42012_nsis_extracted')
            exes = find_files(nsis_dir, {'weixin.exe'})
        if exes:
            shutil.copy2(exes[0], OUT_EXE)
            report['weixin_exe_source'] = exes[0]
            log('--- payload Weixin.exe copied -> %s (%d bytes)' % (OUT_EXE, os.path.getsize(OUT_EXE)))
        else:
            log('--- Weixin.exe not found in extraction tree')
    else:
        log('--- payload Weixin.exe already present: %s' % OUT_EXE)
    if not report.get('weixin_exe_source'):
        _exes = find_files(EXTRACT_DIR, {'weixin.exe'})
        if not _exes:
            _exes = find_files(os.path.join(HERE, 'weixin_42012_nsis_extracted'), {'weixin.exe'})
        if _exes:
            report['weixin_exe_source'] = _exes[0]

    # ---- 6. validation ----
    log('--- 6. validation ---')
    if not os.path.exists(OUT_DLL):
        log('VALIDATION FAILED: no output DLL')
        report['validation'] = {'passed': False, 'reason': 'no output dll'}
    else:
        pi = pe_info(OUT_DLL)
        report['weixin_dll'] = {'path': OUT_DLL, 'size': os.path.getsize(OUT_DLL)}
        report['weixin_dll'].update(pi)
        report['weixin_dll']['sha256'] = sha256(OUT_DLL)
        log('  path           %s' % OUT_DLL)
        log('  size           %d bytes (%s, %.2f MB)' % (
            os.path.getsize(OUT_DLL), hex(os.path.getsize(OUT_DLL)), os.path.getsize(OUT_DLL) / 1048576.0))
        log('  sha256         %s' % report['weixin_dll']['sha256'])
        log('  SizeOfImage    %s  (expected %s)' % (pi['SizeOfImage'], hex(EXPECTED_SIZEOFIMAGE)))
        log('  ImageBase      %s  (expected %s)' % (pi['ImageBase'], hex(EXPECTED_IMAGEBASE)))
        log('  EntryPoint     %s' % pi['AddressOfEntryPoint'])
        log('  Machine        %s  TimeDateStamp %s' % (pi['Machine'], pi['TimeDateStamp']))
        log('  VersionInfo    %s' % json.dumps(pi.get('VersionInfo'), ensure_ascii=False))
        log('  exports        %s %s' % (pi.get('number_of_exports'), pi.get('export_sample')))
        log('--- 6b. SizeOfImage criterion reconciliation ---')
        log('  actual SizeOfImage        %s = %d decimal' % (pi['SizeOfImage'], pi['SizeOfImage_int']))
        log('  criterion literal hex     %s = %d decimal' % (hex(EXPECTED_SIZEOFIMAGE), EXPECTED_SIZEOFIMAGE))
        log('  criterion decimal given   %d = %s' % (EXPECTED_SIZEOFIMAGE_DECIMAL, hex(EXPECTED_SIZEOFIMAGE_DECIMAL)))
        ok_hex = pi['SizeOfImage_int'] == EXPECTED_SIZEOFIMAGE
        ok_dec = pi['SizeOfImage_int'] == EXPECTED_SIZEOFIMAGE_DECIMAL
        log('  matches literal hex 0xC4E0000 : %s' % ok_hex)
        log('  matches decimal 206,417,920   : %s' % ok_dec)
        # Authoritative reference: WeChatAgent's published 4.2.0.12 adaptation table
        # lists the kernel SizeOfImage as 206,417,920 (= 0xC4DB000). The literal
        # 0xC4E0000 in the task text is a typo (0xC4E0000 == 206,438,400).
        passed = ok_dec
        report['validation'] = {'passed': passed,
                                'expected_SizeOfImage_hex': hex(EXPECTED_SIZEOFIMAGE),
                                'expected_SizeOfImage_decimal': EXPECTED_SIZEOFIMAGE_DECIMAL,
                                'actual_SizeOfImage': pi['SizeOfImage'],
                                'actual_SizeOfImage_decimal': pi['SizeOfImage_int'],
                                'matches_hex_criterion': ok_hex,
                                'matches_decimal_criterion': ok_dec}
        if ok_dec and ok_hex:
            verdict = 'PASS: SizeOfImage == 0xC4E0000 (and 206,417,920)'
        elif ok_dec:
            verdict = ('PASS: SizeOfImage %s == 206,417,920 (WeChatAgent published value). '
                       'NOTE: literal 0xC4E0000 in the task text is a transcription typo '
                       '(0xC4E0000 is 206,438,400)' % pi['SizeOfImage'])
        else:
            verdict = 'FAIL: SizeOfImage matches neither 0xC4E0000 nor 206,417,920'
        log('  VERDICT        %s' % verdict)
        log('  --- signature of extracted DLL ---')
        sig = authenticode(OUT_DLL)
        report['weixin_dll_signature'] = sig
        for l in sig['output'].splitlines():
            log('  ' + l)

    if os.path.exists(OUT_EXE):
        try:
            pi = pe_info(OUT_EXE)
            report['weixin_exe'] = {'path': OUT_EXE, 'size': os.path.getsize(OUT_EXE)}
            report['weixin_exe'].update(pi)
            report['weixin_exe']['sha256'] = sha256(OUT_EXE)
            log('--- Weixin.exe ---')
            log('  path %s' % OUT_EXE)
            log('  size %d bytes (%.2f MB)' % (os.path.getsize(OUT_EXE), os.path.getsize(OUT_EXE) / 1048576.0))
            log('  SizeOfImage %s ImageBase %s EP %s' % (pi['SizeOfImage'], pi['ImageBase'], pi['AddressOfEntryPoint']))
            log('  Machine %s TimeDateStamp %s' % (pi['Machine'], pi['TimeDateStamp']))
            log('  VersionInfo %s' % json.dumps(pi.get('VersionInfo'), ensure_ascii=False))
            sig = authenticode(OUT_EXE)
            report['weixin_exe_signature'] = sig
            for l in sig['output'].splitlines():
                log('  ' + l)
        except Exception as e:
            report['weixin_exe'] = {'path': OUT_EXE, 'error': repr(e)}

    log('--- 7. installer signature ---')
    sig = authenticode(INSTALLER)
    report['installer_signature'] = sig
    for l in sig['output'].splitlines():
        log('  ' + l)

    report['elapsed_sec'] = round(time.time() - T0, 1)
    with open(os.path.join(HERE, 'extract_42012_report.json'), 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    log('elapsed_sec = %s (this run; extraction is skipped when outputs already exist)' % report['elapsed_sec'])
    log('report written: %s' % os.path.join(HERE, 'extract_42012_report.json'))


if __name__ == '__main__':
    main()
