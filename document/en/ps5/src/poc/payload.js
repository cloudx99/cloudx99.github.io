// Probe T2b: mmap entry-protection query (non-destructive)
// 3 calls: getpid, mmap(MAP_FIXED RWX), 547(CODE, record)
// 547 (query_memory_protection) writes a 24-byte record:
//   +0x00 start, +0x08 end, +0x10 prot, +0x14 flag
// boot.js beacons the record as PROTO when K2_ARM_NAME = 'T2-PROTO'.
//
// PASS: prot shows X (0x5 or 0x7) -> writable+executable page
// FAIL: prot=0x3 (RW only)       -> X stripped, no crash needed
//
// Previous crash canary (kept for reference):
// Canary: mov eax, 0x12345678; ret -> bytes B8 78 56 34 12 C3
// rax = 0xC312345678B8 via store_rax at [CODE]

function poc_run() {
  globalThis.K2_ARM_NAME = 'T2-PROTO';
  var sw = native_context.targets.syscall_wrapper;
  var CODE = 0x300000000;
  var RECORD = native_context.stage_backing + 0xe000;
  var calls = [];
  // 0: getpid (baseline)
  calls.push({ address: sw, args: [], rax: SYSCALL.getpid });
  // 1: mmap RWX at 0x300000000 (MAP_FIXED|MAP_ANON|MAP_PRIVATE)
  calls.push({ address: sw, args: [CODE, 0x4000, 7, 0x1012, -1, 0], rax: SYSCALL.mmap });
  // 2: query_memory_protection(CODE, RECORD) -- non-destructive
  calls.push({ address: sw, args: [CODE, RECORD], rax: 547 });
  return calls;
}

function poc_post() {
  beacon('POST_ENTER', 't2_proto');
  flush_beacons();
  beacon('POST_DONE', 't2_proto_complete');
  flush_beacons();
}
