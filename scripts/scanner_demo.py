#!/usr/bin/env python3
"""PUBLIC SYNTHETIC local inventory and diff demo; no real custody data."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);parser.add_argument('--binary',type=Path);args=parser.parse_args()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    if args.binary:binary=args.binary.resolve()
    else:
        subprocess.run([sys.executable,'scripts/dev.py','cargo','build','--locked','-p','aevotum-cli'],cwd=ROOT,check=True);binary=ROOT/'target/debug/aevotum'
    for name in ['before','after']:
        source=output/(name+'.json');shutil.copy2(ROOT/'crates/scanner/tests/fixtures'/(name+'.json'),source)
        subprocess.run([str(binary),'scan','manifest',str(source),str(output/name)],check=True)
    subprocess.run([str(binary),'scan','diff',str(output/'before/inventory.json'),str(output/'after/inventory.json'),str(output/'diff')],check=True)
    before=json.loads((output/'before/inventory.json').read_text());after=json.loads((output/'after/inventory.json').read_text())
    def observation(report,subject,rule,purpose):return next(f['observation'] for f in report['findings'] if (f['subject_id'],f['rule_id'],f['purpose'])==(subject,rule,purpose))
    assert observation(before,'subject-a','RECOVERY-COLOCATED','cross_role')=='observed'
    assert observation(after,'subject-a','RECOVERY-COLOCATED','cross_role')=='not_observed_in_scope'
    assert observation(before,'subject-missing','RECOVERY-MISSING','recovery')=='observed'
    assert observation(after,'subject-missing','RECOVERY-MISSING','recovery')=='unknown'
    print(f'Inventory and diff passed. Reports: {output}')

if __name__=='__main__':main()
