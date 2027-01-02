// Drive the same fixed ABI from an import-free WebAssembly instance. Diagnostic
// entropy and all witness data below are public and intentionally reproducible.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
const module = new WebAssembly.Module(readFileSync(process.argv[2]));
assert.deepEqual(WebAssembly.Module.imports(module), []);
const {exports: e} = new WebAssembly.Instance(module);
const bytes = new Uint8Array(e.memory.buffer);
assert.notEqual(e.xmt_call(5,bytes.length-1,889456,0,0),0);
assert.notEqual(e.xmt_call(1,e.xmt_input(),64,bytes.length-1,3584),0);
const seed = n => createHash('sha256').update('public conformance example/'+n).digest();
const u64 = n => {const b=Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b;};
function call(op,input,size) {
  bytes.set(input,e.xmt_input());
  const status=e.xmt_call(op,e.xmt_input(),input.length,size ? e.xmt_output() : 0,size);
  assert.equal(status,0,'operation '+op);
  return Buffer.from(bytes.subarray(e.xmt_output(),e.xmt_output()+size));
}
const notes=[], witnesses=[];
for(let i=0;i<100;i++){
  const secret=seed(4*i), serial=seed(4*i+1), amount=u64(i+1);
  const pk=call(1,Buffer.concat([secret,serial]),3584);
  const minted=call(2,Buffer.concat([amount,seed(4*i+2)]),4941);
  assert.deepEqual(call(3,Buffer.concat([amount,minted.subarray(4480)]),4480),minted.subarray(0,4480));
  notes.push(Buffer.concat([pk,minted.subarray(0,4480)]));
  witnesses.push(Buffer.concat([secret,serial,minted.subarray(4480),amount]));
}
const keys=Buffer.concat([0,1].map(i=>call(1,Buffer.concat([seed(600+i),seed(700+i)]),3584)));
const ring=Buffer.concat(notes), row=Buffer.alloc(4);row.writeUInt32LE(17);
const start=performance.now();
const spend=call(4,Buffer.concat([ring,row,witnesses[34],witnesses[35],keys,u64(27),u64(44),seed(999)]),76810);
const wire=Buffer.concat([ring,keys,spend.subarray(0,8960),spend.subarray(9882)]);
call(5,wire,0);
if(process.argv[3]){
  const native=readFileSync(process.argv[3]);
  call(5,native,0);
  const input = readFileSync(process.argv[3]+'.fee-input');
  const expected = readFileSync(process.argv[3]+'.fee-wire');
  const paid = call(7,input,76810);
  const actual = Buffer.concat([input.subarray(0,8+806400),input.subarray(-7216,-48),
    paid.subarray(0,8960),paid.subarray(9882)]);
  assert.deepEqual(actual, expected);
  call(8,actual,0);
  assert.deepEqual(native.subarray(0,806400+7168),wire.subarray(0,806400+7168));
}
if(process.argv[4])writeFileSync(process.argv[4],wire);
e.xmt_clear();
assert(bytes.subarray(e.xmt_input(),e.xmt_input()+889464).every(b=>b===0));
assert(bytes.subarray(e.xmt_output(),e.xmt_output()+76810).every(b=>b===0));
console.log('WASM accepted real 100-note spend and native vector; independent wallet outputs; ms',Math.round(performance.now()-start));
