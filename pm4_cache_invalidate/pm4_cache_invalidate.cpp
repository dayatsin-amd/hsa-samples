// Sample: invalidate GPU caches by submitting a PM4 ACQUIRE_MEM packet through
// an AQL queue, without using the ROCr internal queue helpers.
//
// This mirrors what rocr::AMD::GpuAgent::InvalidateCodeCaches() does via
// AqlQueue::ExecutePM4(), but only with the public HSA API:
//
//   1. Build a PM4 ACQUIRE_MEM packet that invalidates the I$/K$/V$/L1/L2
//      caches (encoding depends on the GPU generation, gfx9 .. gfx12).
//   2. Copy that PM4 packet into an indirect buffer (IB) that is accessible
//      by the GPU.
//   3. Build an AMD vendor-specific AQL packet (format PM4_IB) whose payload
//      is a PM4 INDIRECT_BUFFER command pointing at the IB.
//   4. Write the AQL packet into a user-created HSA queue, ring the doorbell
//      and wait on the packet's completion signal.
//
// Usage: pm4_cache_invalidate [-g <gpu index>] [-r]
//   -g <idx>  GPU agent to use (default 0)
//   -r        Invalidate only a range (a small allocation) instead of all
//             addresses.
//
// Build:
//   g++ -std=c++17 pm4_cache_invalidate.cpp -I/opt/rocm/include
//       -L/opt/rocm/lib -lhsa-runtime64 -o pm4_cache_invalidate
//
// Exit code: 0 on success, non-zero on failure or unsupported GPU.

#include <hsa/hsa.h>
#include <hsa/hsa_ext_amd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#define CK(x)                                                                         \
  do {                                                                                \
    hsa_status_t s_ = (x);                                                            \
    if (s_ != HSA_STATUS_SUCCESS) {                                                   \
      const char* msg_ = nullptr;                                                     \
      hsa_status_string(s_, &msg_);                                                   \
      fprintf(stderr, "HSA error 0x%x (%s) at %s:%d\n", s_, msg_ ? msg_ : "?",        \
              __FILE__, __LINE__);                                                    \
      exit(1);                                                                        \
    }                                                                                 \
  } while (0)

namespace {

// ---------------------------------------------------------------------------
// PM4 encodings (see drivers/gpu/drm/amd/amdkfd/kfd_pm4_opcodes.h and the
// ACQUIRE_MEM packet definition for each generation).
// ---------------------------------------------------------------------------
constexpr uint32_t PM4_IT_INDIRECT_BUFFER = 0x3F;
constexpr uint32_t PM4_IT_ACQUIRE_MEM = 0x58;

// PM4 type-3 header. The "shader type" bit is only used by gfx7, which is not
// supported here, so it is always zero.
constexpr uint32_t Pm4Hdr(uint32_t it_opcode, uint32_t pkt_size_dw) {
  return ((it_opcode & 0xFFu) << 8) | (((pkt_size_dw - 2) & 0x3FFFu) << 16) | (3u << 30);
}

// ACQUIRE_MEM DW1 COHER_CNTL (gfx9).
constexpr uint32_t COHER_CNTL_TC_WB_ACTION_ENA = 1u << 18;
constexpr uint32_t COHER_CNTL_TC_ACTION_ENA = 1u << 23;
constexpr uint32_t COHER_CNTL_SH_KCACHE_ACTION_ENA = 1u << 27;
constexpr uint32_t COHER_CNTL_SH_ICACHE_ACTION_ENA = 1u << 29;

// ACQUIRE_MEM DW7 GCR_CNTL (gfx10 and newer).
constexpr uint32_t GCR_GLI_INV_ALL = 1u << 0;
constexpr uint32_t GCR_GLI_INV_RANGE = 2u << 0;
constexpr uint32_t GCR_GLK_INV = 1u << 7;
constexpr uint32_t GCR_GLV_INV = 1u << 8;
constexpr uint32_t GCR_GL1_INV = 1u << 9;
constexpr uint32_t GCR_GL2_RANGE_ALL = 0u << 11;
constexpr uint32_t GCR_GL2_RANGE_RANGE = 2u << 11;
constexpr uint32_t GCR_GL2_INV = 1u << 14;
constexpr uint32_t GCR_SEQ_REVERSE = 2u << 16;

constexpr uint32_t PM4_IB_SIZE_BYTES = 0x1000;

// AMD vendor-specific AQL packet that makes the packet processor jump to a
// PM4 indirect buffer. Exactly one 64 byte AQL slot.
constexpr uint16_t AMD_AQL_FORMAT_PM4_IB = 0x1;

struct AmdAqlPm4Ib {
  uint16_t header;
  uint16_t ven_hdr;
  uint32_t ib_jump_cmd[4];
  uint32_t dw_cnt_remain;
  uint32_t reserved[8];
  hsa_signal_t completion_signal;
};
static_assert(sizeof(AmdAqlPm4Ib) == 64, "AQL packet must be 64 bytes");

struct GfxVersion {
  uint32_t major = 0;
  uint32_t minor = 0;
};

// Parses "gfx942", "gfx90a", "gfx1030", "gfx1250" ... into major/minor.
// The last character is the stepping, the one before it the minor version,
// everything before that the major version.
bool ParseGfxName(const std::string& name, GfxVersion* ver) {
  if (name.compare(0, 3, "gfx") != 0) return false;
  std::string digits = name.substr(3, name.find(':') - 3);
  if (digits.size() < 3 || digits.size() > 4) return false;
  for (char c : digits.substr(0, digits.size() - 1)) {
    if (c < '0' || c > '9') return false;
  }
  ver->major = std::stoul(digits.substr(0, digits.size() - 2));
  ver->minor = std::stoul(digits.substr(digits.size() - 2, 1));
  return true;
}

// Builds an ACQUIRE_MEM packet that invalidates the shader instruction/scalar/
// vector caches and the L2. If |ptr| is non-null only the range
// [ptr, ptr + size) is targeted where the hardware supports it. Returns the
// packet size in dwords, or 0 if the generation is unsupported.
uint32_t BuildCacheInvalidate(const GfxVersion& v, const void* ptr, size_t size,
                              uint32_t pkt[8]) {
  memset(pkt, 0, 8 * sizeof(uint32_t));
  uint32_t size_dw;

  if (v.major == 9) {
    // gfx9: ACQUIRE_MEM is 7 dwords and uses COHER_CNTL.
    pkt[1] = COHER_CNTL_SH_ICACHE_ACTION_ENA | COHER_CNTL_SH_KCACHE_ACTION_ENA |
             COHER_CNTL_TC_ACTION_ENA | COHER_CNTL_TC_WB_ACTION_ENA;
    size_dw = 7;
  } else if (v.major == 12 && (v.minor == 5 || v.minor == 6)) {
    // K$/V$ are maintained by dispatch on these parts; GCR_CNTL[9] is
    // reserved. Only invalidate I$ and GL2, and honor the range.
    pkt[7] = (ptr ? GCR_GLI_INV_RANGE : GCR_GLI_INV_ALL) |
             (ptr ? GCR_GL2_RANGE_RANGE : GCR_GL2_RANGE_ALL) | GCR_GL2_INV | GCR_SEQ_REVERSE;
    size_dw = 8;
  } else if (v.major >= 10 && v.major <= 12) {
    // gfx10 .. gfx12: ACQUIRE_MEM is 8 dwords and uses GCR_CNTL.
    pkt[7] = GCR_GLI_INV_ALL | GCR_GLK_INV | GCR_GLV_INV | GCR_GL1_INV | GCR_GL2_INV;
    size_dw = 8;
  } else {
    return 0;
  }

  pkt[0] = Pm4Hdr(PM4_IT_ACQUIRE_MEM, size_dw);

  if (ptr) {
    // COHER_BASE and COHER_SIZE are in units of 256 bytes. Round the range
    // outward so that the whole [ptr, ptr + size) is covered.
    uint64_t start = reinterpret_cast<uint64_t>(ptr) & ~0xFFull;
    uint64_t end = (reinterpret_cast<uint64_t>(ptr) + size + 0xFF) & ~0xFFull;
    uint64_t granules = (end - start) >> 8;
    pkt[2] = static_cast<uint32_t>(granules);                // COHER_SIZE
    pkt[3] = static_cast<uint32_t>(granules >> 32) & 0xFF;   // COHER_SIZE_HI
    pkt[4] = static_cast<uint32_t>(start >> 8);              // COHER_BASE
    pkt[5] = static_cast<uint32_t>(start >> 40) & 0xFFFFFF;  // COHER_BASE_HI
  } else {
    // All addresses.
    pkt[2] = 0xFFFFFFFF;
    pkt[3] = 0xFF;
  }
  return size_dw;
}

// ---------------------------------------------------------------------------
// HSA helpers
// ---------------------------------------------------------------------------
struct Agents {
  std::vector<hsa_agent_t> gpus;
  hsa_agent_t cpu = {0};
  bool have_cpu = false;
};

hsa_status_t CollectAgents(hsa_agent_t agent, void* data) {
  auto* a = static_cast<Agents*>(data);
  hsa_device_type_t dt;
  CK(hsa_agent_get_info(agent, HSA_AGENT_INFO_DEVICE, &dt));
  if (dt == HSA_DEVICE_TYPE_GPU) {
    a->gpus.push_back(agent);
  } else if (dt == HSA_DEVICE_TYPE_CPU && !a->have_cpu) {
    a->cpu = agent;
    a->have_cpu = true;
  }
  return HSA_STATUS_SUCCESS;
}

struct PoolSearch {
  hsa_amd_memory_pool_t pool = {0};
  bool found = false;
};

// Finds a fine-grained system memory pool that can be allocated by the runtime.
hsa_status_t FindFineGrainedPool(hsa_amd_memory_pool_t pool, void* data) {
  auto* ps = static_cast<PoolSearch*>(data);
  if (ps->found) return HSA_STATUS_SUCCESS;

  hsa_amd_segment_t seg;
  CK(hsa_amd_memory_pool_get_info(pool, HSA_AMD_MEMORY_POOL_INFO_SEGMENT, &seg));
  if (seg != HSA_AMD_SEGMENT_GLOBAL) return HSA_STATUS_SUCCESS;

  uint32_t flags;
  CK(hsa_amd_memory_pool_get_info(pool, HSA_AMD_MEMORY_POOL_INFO_GLOBAL_FLAGS, &flags));
  if (!(flags & HSA_AMD_MEMORY_POOL_GLOBAL_FLAG_FINE_GRAINED)) return HSA_STATUS_SUCCESS;

  bool alloc_allowed = false;
  CK(hsa_amd_memory_pool_get_info(pool, HSA_AMD_MEMORY_POOL_INFO_RUNTIME_ALLOC_ALLOWED,
                                  &alloc_allowed));
  if (!alloc_allowed) return HSA_STATUS_SUCCESS;

  ps->pool = pool;
  ps->found = true;
  return HSA_STATUS_SUCCESS;
}

// Allocates fine-grained system memory and gives |gpu| access to it. The
// returned pointer is directly usable as a GPU virtual address.
void* AllocGpuVisible(hsa_amd_memory_pool_t pool, hsa_agent_t gpu, size_t size) {
  void* p = nullptr;
  CK(hsa_amd_memory_pool_allocate(pool, size, 0, &p));
  CK(hsa_amd_agents_allow_access(1, &gpu, nullptr, p));
  return p;
}

}  // namespace

int main(int argc, char** argv) {
  uint32_t gpu_index = 0;
  bool use_range = false;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "-g") && i + 1 < argc) {
      gpu_index = static_cast<uint32_t>(atoi(argv[++i]));
    } else if (!strcmp(argv[i], "-r")) {
      use_range = true;
    } else {
      fprintf(stderr, "Usage: %s [-g <gpu index>] [-r]\n", argv[0]);
      return 2;
    }
  }

  CK(hsa_init());

  Agents agents;
  CK(hsa_iterate_agents(CollectAgents, &agents));
  if (gpu_index >= agents.gpus.size() || !agents.have_cpu) {
    fprintf(stderr, "GPU %u not found (%zu GPU agent(s))\n", gpu_index, agents.gpus.size());
    return 1;
  }
  hsa_agent_t gpu = agents.gpus[gpu_index];

  char name[64] = {0};
  CK(hsa_agent_get_info(gpu, HSA_AGENT_INFO_NAME, name));
  GfxVersion ver;
  if (!ParseGfxName(name, &ver)) {
    fprintf(stderr, "Cannot parse GPU name '%s'\n", name);
    return 1;
  }
  printf("GPU %u: %s (gfx major %u, minor %u)\n", gpu_index, name, ver.major, ver.minor);

  // 1. PM4 command: ACQUIRE_MEM cache invalidate.
  //    For the range variant, allocate a buffer whose lines we invalidate.
  PoolSearch ps;
  CK(hsa_amd_agent_iterate_memory_pools(agents.cpu, FindFineGrainedPool, &ps));
  if (!ps.found) {
    fprintf(stderr, "No fine-grained system memory pool found\n");
    return 1;
  }

  constexpr size_t kRangeSize = 0x10000;
  void* range_buf = use_range ? AllocGpuVisible(ps.pool, gpu, kRangeSize) : nullptr;

  uint32_t pm4[8];
  uint32_t pm4_dw = BuildCacheInvalidate(ver, range_buf, kRangeSize, pm4);
  if (pm4_dw == 0) {
    fprintf(stderr, "gfx%u is not supported (gfx9 .. gfx12 only)\n", ver.major);
    return 1;
  }

  // 2. Copy the PM4 into a GPU visible indirect buffer.
  void* ib = AllocGpuVisible(ps.pool, gpu, PM4_IB_SIZE_BYTES);
  memset(ib, 0, PM4_IB_SIZE_BYTES);
  memcpy(ib, pm4, pm4_dw * sizeof(uint32_t));

  // 3. Queue and completion signal.
  hsa_queue_t* queue = nullptr;
  CK(hsa_queue_create(gpu, 64, HSA_QUEUE_TYPE_MULTI, nullptr, nullptr, UINT32_MAX,
                      UINT32_MAX, &queue));

  hsa_signal_t done;
  CK(hsa_signal_create(1, 0, nullptr, &done));

  // 4. AQL vendor-specific packet carrying a PM4 INDIRECT_BUFFER command.
  //    IB_BASE is dword aligned: DW1 holds addr[31:2], DW2 holds addr[47:32].
  constexpr uint32_t ib_jump_dw = 4;
  const uint64_t ib_addr = reinterpret_cast<uint64_t>(ib);

  AmdAqlPm4Ib pkt = {};
  pkt.ven_hdr = AMD_AQL_FORMAT_PM4_IB;
  pkt.ib_jump_cmd[0] = Pm4Hdr(PM4_IT_INDIRECT_BUFFER, ib_jump_dw);
  pkt.ib_jump_cmd[1] = static_cast<uint32_t>(ib_addr) & 0xFFFFFFFCu;
  pkt.ib_jump_cmd[2] = static_cast<uint32_t>(ib_addr >> 32) & 0xFFFFu;
  pkt.ib_jump_cmd[3] = (pm4_dw & 0xFFFFFu) /* IB_SIZE in dwords */ | (1u << 23) /* IB_VALID */;
  pkt.dw_cnt_remain = 0xA;
  pkt.completion_signal = done;

  // The AQL packet header carries the packet type and fence scopes. No extra
  // fences are needed: ACQUIRE_MEM does the cache maintenance itself.
  const uint16_t header = static_cast<uint16_t>(
      (HSA_PACKET_TYPE_VENDOR_SPECIFIC << HSA_PACKET_HEADER_TYPE) |
      (HSA_FENCE_SCOPE_NONE << HSA_PACKET_HEADER_SCACQUIRE_FENCE_SCOPE) |
      (HSA_FENCE_SCOPE_NONE << HSA_PACKET_HEADER_SCRELEASE_FENCE_SCOPE));

  // Reserve a slot, wait for ring space.
  const uint64_t write_idx = hsa_queue_add_write_index_screlease(queue, 1);
  while (write_idx - hsa_queue_load_read_index_scacquire(queue) >= queue->size) {
  }

  auto* slot = reinterpret_cast<uint32_t*>(
      static_cast<uint8_t*>(queue->base_address) + (write_idx % queue->size) * sizeof(pkt));

  // Write the body first, then publish the packet by atomically storing the
  // first dword (header + vendor header). Until then the slot stays INVALID
  // and the packet processor will not consume it.
  uint32_t dw0;
  memcpy(&dw0, &pkt, sizeof(dw0));
  dw0 = (dw0 & 0xFFFF0000u) | header;
  memcpy(&slot[1], reinterpret_cast<uint32_t*>(&pkt) + 1, sizeof(pkt) - sizeof(uint32_t));
  __atomic_store_n(&slot[0], dw0, __ATOMIC_RELEASE);

  // Ring the doorbell.
  hsa_signal_store_screlease(queue->doorbell_signal, static_cast<hsa_signal_value_t>(write_idx));

  // Wait for the command processor to finish the PM4 and decrement the signal.
  hsa_signal_value_t v = hsa_signal_wait_scacquire(done, HSA_SIGNAL_CONDITION_LT, 1,
                                                   5ull * 1000 * 1000 * 1000,
                                                   HSA_WAIT_STATE_BLOCKED);
  bool ok = (v == 0);
  printf("Cache invalidate (%s) PM4 %s (%u dwords)\n",
         use_range ? "range" : "all", ok ? "completed" : "TIMED OUT", pm4_dw);

  hsa_signal_destroy(done);
  hsa_queue_destroy(queue);
  hsa_amd_memory_pool_free(ib);
  if (range_buf) hsa_amd_memory_pool_free(range_buf);
  hsa_shut_down();

  printf("%s\n", ok ? "PASS" : "FAIL");
  return ok ? 0 : 1;
}
