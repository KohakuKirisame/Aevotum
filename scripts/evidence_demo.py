#!/usr/bin/env python3
"""PUBLIC SYNTHETIC local evidence. The producer records endpoints before transfer."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from recovery_demo import ROOT, TRUSTED


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True,help='New directory, preferably under .local/')
    parser.add_argument('--binary',type=Path,help='Explicit built CLI; skip Cargo build')
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    if args.binary:binary=args.binary.resolve()
    else:
        subprocess.run([sys.executable,'scripts/dev.py','cargo','build','--locked','-p','aevotum-cli'],cwd=ROOT,check=True)
        binary=ROOT/'target/debug/aevotum'
    subprocess.run([sys.executable,'scripts/recovery_demo.py','--binary',str(binary),'--output',str(output/'producer')],cwd=ROOT,check=True)
    results=[]
    for name in ['recovery','pre-freeze']:
        # Read the producer's trusted local result, BEFORE importing any bundle.
        summary=json.loads((output/'producer'/f'{name}.json').read_text())['summary']
        expected=f"{summary['event_count']}:{summary['height']}:{summary['execution_digest']}"
        bundle=output/f'{name}.evidence'
        export=subprocess.run([str(binary),'evidence','export',str(output/'producer'/f'{name}.local'),str(bundle),TRUSTED],check=True,capture_output=True)
        verify=subprocess.run([str(binary),'evidence','verify',str(bundle),TRUSTED,expected],check=True,capture_output=True)
        report=json.loads(verify.stdout)
        assert report['outcome']=='verified' and report['terminal']==summary
        assert report['latest_state']=='not_established'
        (output/f'{name}-export.json').write_bytes(export.stdout)
        (output/f'{name}-verified.json').write_bytes(verify.stdout)
        results.append({'scenario':name,'external_trusted_genesis':TRUSTED,'external_expected_endpoint':expected,'bundle_bytes':bundle.stat().st_size,'as_of_height':report['as_of_height']})
    (output/'results.json').write_text(json.dumps({'execution_profile':'local','public_synthetic_inputs':True,'scenarios':results},indent=2)+'\n')
    print(f'Offline evidence verified against producer-recorded endpoints. Evidence: {output}')


if __name__=='__main__':main()
