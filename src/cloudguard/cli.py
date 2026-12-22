import argparse
import json
from pathlib import Path
from .scanner import scan_paths

def main():
    parser = argparse.ArgumentParser(description="Scan local infrastructure configuration files.")
    sub = parser.add_subparsers(dest="command",required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("paths",nargs="+")
    scan.add_argument("--format",choices=["json"],default="json")
    scan.add_argument("--output")
    args = parser.parse_args()
    files = []
    for item in args.paths:
        p = Path(item)
        if p.is_file():
            files.append(str(p))
        elif p.is_dir():
            files.extend(str(x) for x in p.rglob("*") if x.is_file() and
                         (x.suffix.lower() in {".tf",".yaml",".yml"} or x.name.lower()=="dockerfile"))
    report = json.dumps(scan_paths(files),indent=2)
    if args.output:
        Path(args.output).write_text(report+"\n",encoding="utf-8")
    else:
        print(report)
