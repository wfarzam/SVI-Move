#!/usr/bin/env python3
import argparse
import ipaddress
import re
import sys
import threading
from datetime import datetime
from pathlib import Path

# --- Netmiko import block (works on all versions) ---
from netmiko import ConnectHandler
try:
    from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException
except ImportError:
    from netmiko.ssh_exception import NetmikoTimeoutException, NetmikoAuthenticationException
# -----------------------------------------------------

# ===== Device credentials =====
CAT = {
    "device_type": "cisco_xe",
    "host": "172.18.253.113",
    "username": "admin",
    "password": "cisco",
    "fast_cli": True,
}
N9K_PRIMARY = {
    "device_type": "cisco_nxos",
    "host": "172.18.253.111",
    "username": "admin",
    "password": "cisco",
    "fast_cli": True,
}
N9K_SECONDARY = {
    "device_type": "cisco_nxos",
    "host": "172.18.253.112",
    "username": "admin",
    "password": "cisco",
    "fast_cli": True,
}

ROLLBACK_DIR = Path("./rollbacks")
ROLLBACK_DIR.mkdir(exist_ok=True)

# ----------------------------------------------------------------------
def fatal(msg, extra=None):
    print(f"[ERROR] {msg}", file=sys.stderr)
    if extra:
        print(extra, file=sys.stderr)
    sys.exit(1)

def connect(params, name):
    try:
        conn = ConnectHandler(**params)
        # disable paging/line wrap
        try:
            conn.send_command_timing("terminal length 0")
            conn.send_command_timing("terminal width 511")
        except Exception:
            pass
        return conn
    except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
        fatal(f"Unable to connect to {name} ({params.get('host')}): {e}")

def dotted_area(area_str):
    area_str = (area_str or "").strip()
    if area_str.isdigit():
        return f"0.0.0.{area_str}"
    return area_str if len(area_str.split(".")) == 4 else "0.0.0.0"

def sanitize_text_keep_symbols(s):
    """
    Preserve punctuation like _, -, # exactly as provided.
    Only strip CR/LF and condense whitespace at edges.
    """
    if s is None:
        return ""
    s = s.replace("\r", "").strip()
    return re.sub(r"\s+", " ", s)

def sanitize_vlan_name(desc):
    """
    NX-OS VLAN 'name' max length is 32; preserve symbols.
    """
    cleaned = sanitize_text_keep_symbols(desc)
    if len(cleaned) > 32:
        print(f"[WARN] VLAN name longer than 32 chars; truncating: '{cleaned}'")
    return cleaned[:32] if cleaned else "L2-VLAN"

def parse_catalyst_ip_from_show_ip_int(show_ip_out):
    text = (show_ip_out or "").replace("\r", "")
    m = re.search(r"Internet address is\s+(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})", text)
    if m:
        ip = m.group(1); prefix = int(m.group(2))
        mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
        return ip, mask
    m2 = re.search(r"Primary address is\s+(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})", text)
    if m2:
        ip = m2.group(1); prefix = int(m2.group(2))
        mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
        return ip, mask
    return None, None

def parse_catalyst_svi_block(block_text, vlan_id, show_ip_out=None, verbose=False):
    """
    Parse exact 'show running-config interface VlanX' block.
    Fallback to 'show ip interface VlanX' for IP if needed.
    Also collects all DHCP helper addresses.
    """
    blk = (block_text or "").replace("\r", "")
    if verbose:
        print("\n--- Catalyst 'show run interface' block ---")
        print(blk)
        print("--- end block ---\n")

    if not re.search(rf"^interface\s+Vlan{vlan_id}\s*$", blk, flags=re.MULTILINE):
        fatal(f"Unexpected interface block (did not find 'interface Vlan{vlan_id}')", extra=blk[:500])

    # SVI description
    desc_m = re.search(r"^\s*description\s+(.+)$", blk, flags=re.MULTILINE)
    svi_desc = sanitize_text_keep_symbols(desc_m.group(1)) if desc_m else f"VLAN {vlan_id}"

    # VRF (will be removed during migration)
    vrf_m = re.search(r"^\s*ip vrf forwarding\s+(\S+)\s*$", blk, flags=re.MULTILINE)
    vrf = vrf_m.group(1) if vrf_m else None

    # IP from running-config
    ip_addr = mask = None
    m = re.search(r"^\s*ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)(?:\s+primary)?\s*$",
                  blk, flags=re.MULTILINE)
    if m:
        ip_addr, mask = m.group(1), m.group(2)
    else:
        m2 = re.search(r"^\s*ip address\s+(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})\s*$", blk, flags=re.MULTILINE)
        if m2:
            ip_addr = m2.group(1)
            prefix = int(m2.group(2))
            mask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)

    # Fallback to 'show ip interface'
    if (ip_addr is None or mask is None) and show_ip_out:
        if verbose:
            print("\n--- Catalyst 'show ip interface' block ---")
            print(show_ip_out.replace("\r", ""))
            print("--- end block ---\n")
        ip2, mask2 = parse_catalyst_ip_from_show_ip_int(show_ip_out)
        if ip2 and mask2:
            ip_addr, mask = ip2, mask2

    if not ip_addr or not mask:
        fatal(f"SVI Vlan{vlan_id} has no IPv4 address configured.",
              extra="(Parsing tried 'show run interface' and 'show ip interface')")

    # OSPF area (optional)
    area = "0"
    ospf_m = re.search(r"^\s*ip ospf\s+\d+\s+area\s+(\S+)\s*$", blk, flags=re.MULTILINE)
    if ospf_m:
        area = ospf_m.group(1)

    # DHCP helpers (support both 'ip helper address' and 'ip helper-address')
    helpers = re.findall(r"^\s*ip helper[- ]address\s+(\d+\.\d+\.\d+\.\d+)\s*$", blk, flags=re.MULTILINE)
    return {
        "svi_desc": svi_desc,
        "vrf": vrf,
        "ip_addr": ip_addr,
        "mask": mask,
        "ospf_area": area,
        "helpers": helpers,
        "block": blk,
    }

def parse_catalyst_vlan_block(vlan_block_text, vlan_id, verbose=False):
    """
    Parse VLAN L2 block for name/description:
      vlan <id>
        name <text>        <- preferred
        description <text> <- fallback if no 'name'
    """
    blk = (vlan_block_text or "").replace("\r", "")
    if verbose:
        print("\n--- Catalyst 'show run | section ^vlan <ID>' block ---")
        print(blk)
        print("--- end block ---\n")

    if not re.search(r"^vlan\s+{}\s*$".format(vlan_id), blk, flags=re.MULTILINE):
        return None

    name_m = re.search(r"^\s*name\s+(.+)$", blk, flags=re.MULTILINE)
    if name_m:
        return sanitize_text_keep_symbols(name_m.group(1))

    desc_m = re.search(r"^\s*description\s+(.+)$", blk, flags=re.MULTILINE)
    if desc_m:
        return sanitize_text_keep_symbols(desc_m.group(1))

    return None

def compute_hsrp_addresses(ip_addr, mask):
    net = ipaddress.ip_interface(f"{ip_addr}/{mask}")
    base = int(net.network.network_address)
    vip_ip = ipaddress.IPv4Address(base + 1)
    pri_ip = ipaddress.IPv4Address(base + 2)
    sec_ip = ipaddress.IPv4Address(base + 3)
    return str(vip_ip), str(pri_ip), str(sec_ip), net.network.prefixlen

def nxos_build_config(dst_vlan, vlan_name, if_desc, vip, pri_ip, sec_ip, prefixlen, ospf_area_dotted, helpers, primary=True):
    """
    Build NX-OS config lines. Adds ip dhcp relay address for each helper.
    """
    svi = f"Vlan{dst_vlan}"
    hsrp_grp = str(dst_vlan)

    vlan_lines = [
        f"vlan {dst_vlan}",
        f"  name {vlan_name}",
    ]
    svi_lines = [
        f"interface {svi}",
        f"  description {if_desc}",
        f"  no shutdown",
        f"  mtu 9216",
        f"  no ip redirects",
        f"  ip address {(pri_ip if primary else sec_ip)}/{prefixlen}",
        f"  no ipv6 redirects",
        f"  ip ospf passive-interface",
        f"  ip router ospf 1 area {ospf_area_dotted}",
        f"  hsrp version 2",
        f"  hsrp {hsrp_grp}",
    ]
    if primary:
        svi_lines += ["    preempt", "    priority 255", "    timers 1 3", f"    ip {vip}"]
    else:
        svi_lines += ["    priority 254", "    timers 1 3", f"    ip {vip}"]

    # Add DHCP relays (one per helper)
    for ip in helpers or []:
        svi_lines.append(f"  ip dhcp relay address {ip}")

    features = ["feature interface-vlan", "feature hsrp", "feature ospf", "ip routing"]
    return features + vlan_lines + svi_lines

def remove_catalyst_svi_and_vlan(conn_cat, vlan_id, keep_l2=False, dry_run=False):
    """
    Remove VRF under SVI, default the SVI, delete SVI; optionally delete L2 VLAN too.
    """
    cmds = [
        f"interface Vlan{vlan_id}",
        f" no ip vrf forwarding vr-elements-hpc",
        " exit",
        f"default interface Vlan{vlan_id}",
        f"no interface Vlan{vlan_id}",
    ]
    if not keep_l2:
        cmds.append(f"no vlan {vlan_id}")

    if dry_run:
        print("[DRY-RUN] Catalyst cleanup commands:")
        for c in cmds:
            print(" ", c)
        return
    out = conn_cat.send_config_set(cmds)
    print(out)

def validate_nexus_config(nx_params, vlan_id, vip):
    conn = connect(nx_params, f"Validation on {nx_params['host']}")
    output = {}
    svi_out = conn.send_command(f"show run interface Vlan{vlan_id}")
    hsrp_out = conn.send_command(f"show hsrp brief | inc Vlan{vlan_id}")
    ospf_out = conn.send_command(f"show ip ospf interface brief | inc Vlan{vlan_id}")
    output["SVI_present"] = f"interface Vlan{vlan_id}" in svi_out
    output["HSRP_VIP_OK"] = vip in hsrp_out
    if "Active" in hsrp_out:
        output["HSRP_role"] = "Active"
    elif "Standby" in hsrp_out:
        output["HSRP_role"] = "Standby"
    else:
        output["HSRP_role"] = "Unknown"
    output["OSPF_OK"] = "Vlan" in ospf_out
    conn.disconnect()
    return output

def verify_catalyst_removed(conn_cat, vlan_id):
    results = {}
    run_int = conn_cat.send_command(f"show running-config interface Vlan{vlan_id}", use_textfsm=False) or ""
    results["SVI_gone"] = f"interface Vlan{vlan_id}" not in run_int
    show_vlan = conn_cat.send_command(f"show vlan id {vlan_id}", use_textfsm=False) or ""
    results["L2VLAN_gone"] = ("VLAN does not exist" in show_vlan) or (re.search(rf"\b{vlan_id}\b", show_vlan) is None)
    return results

# ------------------------- VLAN FILE (IDs only) -----------------------
def parse_vlan_ids_file(path, verbose=False):
    """
    Each non-empty, non-comment line is just a VLAN ID, e.g.:
      101
      102
      103
    Returns a sorted list of unique ints.
    """
    ids = set()
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                m = re.match(r"^\d{1,4}$", line)
                if not m:
                    # tolerate 'vlan 101' accidentally
                    m2 = re.match(r"(?i)^(?:vlan\s+)?(\d{1,4})$", line)
                    if m2:
                        ids.add(int(m2.group(1)))
                    continue
                ids.add(int(line))
    except FileNotFoundError:
        fatal(f"File not found: {path}")

    out = sorted(ids)
    if verbose:
        print(f"\n--- vlans.txt parsed VLAN IDs: {out} ---\n")
    return out

# --------------------------- MIGRATION CORE ---------------------------
def migrate_one_vlan(vlan_id, dst_vlan, keep_src_l2vlan, dry_run, verbose):
    # === 1. Connect to Catalyst & fetch exact blocks ===
    cat = connect(CAT, "Catalyst 9500")
    run_blk = cat.send_command(f"show running-config interface Vlan{vlan_id}", use_textfsm=False)
    show_ip_blk = cat.send_command(f"show ip interface Vlan{vlan_id}", use_textfsm=False)
    vlan_blk = cat.send_command(f"show running-config | section ^vlan {vlan_id}$", use_textfsm=False)

    if not run_blk or f"interface Vlan{vlan_id}" not in run_blk:
        fatal(f"Could not fetch interface Vlan{vlan_id} from Catalyst. Got:", extra=run_blk)

    svi = parse_catalyst_svi_block(run_blk, vlan_id, show_ip_out=show_ip_blk, verbose=verbose)

    # Determine label: Catalyst VLAN block > Catalyst SVI desc
    vlan_label_cat = parse_catalyst_vlan_block(vlan_blk, vlan_id, verbose=verbose)
    chosen_label = vlan_label_cat or svi["svi_desc"]

    # Final texts for Nexus (preserve symbols)
    vlan_name_nx = sanitize_vlan_name(chosen_label)
    svi_desc_nx  = sanitize_text_keep_symbols(chosen_label)

    ip_addr, mask = svi["ip_addr"], svi["mask"]
    area_dotted = dotted_area(svi["ospf_area"])
    helpers = svi.get("helpers", [])
    vip, pri_ip, sec_ip, prefix = compute_hsrp_addresses(ip_addr, mask)

    print(f"\n=== MIGRATION PLAN VLAN {vlan_id} → {dst_vlan} ===")
    print(f"  Label source        : {'cat-vlan' if vlan_label_cat else 'cat-svi'}")
    print(f"  Label (as written)  : {chosen_label}")
    print(f"  NX-OS VLAN name     : {vlan_name_nx}")
    print(f"  NX-OS SVI desc      : {svi_desc_nx}")
    print(f"  Source IP           : {ip_addr}/{mask}")
    print(f"  VIP / PRI / SEC     : {vip} / {pri_ip} / {sec_ip}")
    print(f"  OSPF Area           : {area_dotted}")
    print(f"  DHCP helpers        : {', '.join(helpers) if helpers else '(none)'}")
    print("  VRF removed         : vr-elements-hpc")
    print(f"  Remove L2 VLAN on Catalyst: {'NO (kept)' if keep_src_l2vlan else 'YES'}\n")

    if dry_run:
        print("[DRY-RUN] Showing intended configs only, no changes applied.\n")

    # === 2. Save rollback & remove Catalyst SVI (+ L2 VLAN by default) ===
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    rb_file = ROLLBACK_DIR / f"cat_Vlan{vlan_id}_rollback_{ts}.txt"
    rb_file.write_text(svi["block"])
    print(f"Rollback file saved: {rb_file}")
    remove_catalyst_svi_and_vlan(cat, vlan_id, keep_l2=keep_src_l2vlan, dry_run=dry_run)
    if not dry_run:
        cat.save_config()
        cat_cleanup = verify_catalyst_removed(cat, vlan_id)
        print(f"Catalyst cleanup verification: {cat_cleanup}")
    cat.disconnect()

    # === 3. Push to both Nexus (with DHCP relays) ===
    cfg_primary = nxos_build_config(dst_vlan, vlan_name_nx, svi_desc_nx, vip, pri_ip, sec_ip,
                                    prefix, area_dotted, helpers, primary=True)
    cfg_secondary = nxos_build_config(dst_vlan, vlan_name_nx, svi_desc_nx, vip, pri_ip, sec_ip,
                                      prefix, area_dotted, helpers, primary=False)

    def push(nx_params, cfg, label):
        nx = connect(nx_params, label)
        out = nx.send_config_set(cfg)
        print(f"\n--- {label} ({nx_params['host']}) CONFIG APPLIED ---\n{out}")
        nx.save_config()
        nx.disconnect()

    if not dry_run:
        t1 = threading.Thread(target=push, args=(N9K_PRIMARY, cfg_primary, "N9K-PRIMARY"))
        t2 = threading.Thread(target=push, args=(N9K_SECONDARY, cfg_secondary, "N9K-SECONDARY"))
        t1.start(); t2.start(); t1.join(); t2.join()

    # === 4. Validation step on Nexus ===
    if not dry_run:
        print("\n=== VALIDATION RESULTS ===")
        val1 = validate_nexus_config(N9K_PRIMARY, dst_vlan, vip)
        val2 = validate_nexus_config(N9K_SECONDARY, dst_vlan, vip)
        print(f"\nN9K-PRIMARY ({N9K_PRIMARY['host']}): {val1}")
        print(f"N9K-SECONDARY ({N9K_SECONDARY['host']}): {val2}")
        if val1["SVI_present"] and val2["SVI_present"] and val1["HSRP_VIP_OK"] and val2["HSRP_VIP_OK"]:
            print("\n✅ VLAN/SVI migration and validation SUCCESSFUL.")
        else:
            print("\n⚠️  Some validation checks FAILED. Please review outputs manually. Use --verbose if needed.")

# ----------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Migrate VLAN SVIs from Catalyst 9500 to Nexus 9K pair.")
    parser.add_argument("--src-vlan", type=int, help="Single VLAN ID to migrate")
    parser.add_argument("--dst-vlan", type=int, help="Destination VLAN ID on Nexus (defaults to same as src)")
    parser.add_argument("--from-file", type=str, help="Path to vlans.txt (each line: VLAN ID)")
    parser.add_argument("--dry-run", action="store_true", help="Show actions without making changes")
    parser.add_argument("--verbose", action="store_true", help="Print fetched Catalyst blocks")
    parser.add_argument("--keep-src-l2vlan", action="store_true",
                        help="Do NOT delete the L2 VLAN on the Catalyst (default is to remove it)")
    args = parser.parse_args()

    if not args.src_vlan and not args.from_file:
        fatal("Provide --src-vlan <id> OR --from-file vlans.txt")

    if args.from_file:
        vlan_ids = parse_vlan_ids_file(args.from_file, verbose=args.verbose)
        if not vlan_ids:
            fatal(f"No usable VLAN IDs found in {args.from_file}")
        for vid in vlan_ids:
            migrate_one_vlan(
                vlan_id=vid,
                dst_vlan=vid,
                keep_src_l2vlan=args.keep_src_l2vlan,
                dry_run=args.dry_run,
                verbose=args.verbose,
            )
    else:
        # Single VLAN mode
        dst_vlan = args.dst_vlan if args.dst_vlan else args.src_vlan
        migrate_one_vlan(
            vlan_id=args.src_vlan,
            dst_vlan=dst_vlan,
            keep_src_l2vlan=args.keep_src_l2vlan,
            dry_run=args.dry_run,
            verbose=args.verbose,
        )

if __name__ == "__main__":
    main()
