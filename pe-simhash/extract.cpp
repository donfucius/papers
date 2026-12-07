// Full-feature extractor for hsscan/libsimhash evaluation.
// One linear pass per executable section collects: opcode pieces (all + API-calling only),
// RIP-relative/absolute code references and data pointer/RVA targets (for referenced strings),
// and per-function API call sequences.
// Usage: extract.exe <list-file>   (one Windows path per line; results on stdout, one line per file)

#include "pefile.hpp"
#include "buffer_hasher.hpp"
#include "simhash.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdio>
#include <cmath>
#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

struct Sec {
    uint32_t va = 0, vsize = 0, ptr = 0, raw = 0;
    bool exec = false, discardable = false;
    char name[9] = {};
    bool isRsrc = false, isRdata = false, isData = false;
};

struct Found {
    size_t sec = 0, start = 0, len = 0;
    bool wide = false;
};

uint32_t U32(const std::vector<uint8_t>& b, size_t off)
{
    uint32_t v = 0;
    std::memcpy(&v, b.data() + off, 4);
    return v;
}

// import slots (slot RVA -> name hash) and import-name ranges (to exclude from string targets)
struct Imports {
    std::unordered_map<uint32_t, uint32_t> slots;                     // slot rva -> name hash
    std::vector<std::pair<uint32_t, uint32_t>> nameRanges;            // [file offset, offset+len) of import names
};

Imports Imports2(const libpe::PeFile& pe, const std::vector<uint8_t>& buf)
{
    Imports im;
    const size_t e = buf.size() >= 0x40 ? U32(buf, 0x3c) : 0;
    uint16_t magic = 0;
    if (e + 26 <= buf.size()) std::memcpy(&magic, buf.data() + e + 24, 2);
    const int ts = magic == 0x20b ? 8 : 4;
    const auto toPtr = [&](uint32_t rva) -> const uint8_t* {
        for (const auto& sec : pe.sections()) {
            const uint32_t extent = (std::max)(sec.Misc.VirtualSize, sec.SizeOfRawData);
            if (rva >= sec.VirtualAddress && uint64_t(rva) < uint64_t(sec.VirtualAddress) + extent) {
                const uint64_t off = uint64_t(rva - sec.VirtualAddress) + sec.PointerToRawData;
                if (off + 1 < buf.size()) return buf.data() + off;
            }
        }
        return nullptr;
    };
    const auto dirs = pe.dataDirectories();
    if (dirs.size() < 2 || dirs[1].Size == 0) return im;
    for (size_t k = 0;; ++k) {
        const auto* d = toPtr(dirs[1].VirtualAddress + uint32_t(k * 20));
        if (!d || size_t(d - buf.data()) + 20 > buf.size()) break;
        uint32_t f[5];
        std::memcpy(f, d, 20);
        if (!(f[0] | f[1] | f[2] | f[3] | f[4])) break;
        if (const auto* p = toPtr(f[3])) {   // DLL name
            uint32_t n = 0;
            while (p + n < buf.data() + buf.size() && p[n] && n < 256) ++n;
            if (n) im.nameRanges.push_back({ uint32_t(p - buf.data()), n });
        }
        const uint32_t nameList = f[0] ? f[0] : f[4];
        const uint32_t slotList = f[4];
        for (size_t i = 0;; ++i) {
            const auto* q = toPtr(uint32_t(nameList + uint32_t(i) * uint32_t(ts)));
            if (!q || size_t(q - buf.data()) + size_t(ts) > buf.size()) break;
            uint64_t t = 0;
            std::memcpy(&t, q, size_t(ts));
            if (t == 0) break;
            if (ts == 8 ? (t >> 63) : (t >> 31)) continue;
            const auto* nm = toPtr(uint32_t(t));
            if (!nm) continue;
            uint32_t n = 0;
            while (nm + 2 + n < buf.data() + buf.size() && nm[2 + n] && n < 256) ++n;
            if (!n) continue;
            const uint32_t h = XXH32(reinterpret_cast<const char*>(nm + 2), n, 0);
            im.slots[uint32_t(slotList + uint32_t(i) * uint32_t(ts))] = h;
            // cover the 2-byte hint as well: string targets point at the hint/name entry
            im.nameRanges.push_back({ uint32_t(nm - buf.data()), n + 2 });
        }
    }
    return im;
}

size_t RunAt(const uint8_t* p, size_t max, bool wide)
{
    size_t k = 0;
    if (!wide) {
        while (k < max && p[k] >= 0x20 && p[k] <= 0x7E) ++k;
        return k;
    }
    while (k + 1 < max && p[k + 1] == 0 && p[k] >= 0x20 && p[k] <= 0x7E) k += 2;
    return k / 2;
}

struct Hashes {
    uint64_t opcAll = 0, opcApi = 0, str = 0, api = 0;
};

// 0 = refs + linear data scan (reference behaviour)
// 1 = refs + code-rooted pointer-table expansion (depth 1)
int g_strMode = 0;
int g_strSec = 0;   // 0 all data sections, 1 exclude .rsrc, 2 only .rdata/.data
int g_ptrDepth = 1;
bool g_dumpStrings = false;
bool g_dumpRefs = false;         // diagnostic: emit every referenced string start (RVA, len, source)
size_t g_resBudget = SIZE_MAX;   // max chunk votes a file may take from resources
bool g_dfCount = false;
bool g_idfOn = false;
std::unordered_map<uint64_t, uint32_t> g_df;
std::unordered_map<uint64_t, float> g_w;
float g_idfDefault = 1.0f;
uint64_t g_dfFiles = 0;
std::string g_dfOut;
bool g_resStats = false;
uint32_t g_resTypes = 0;    // accepted resource types (bitmask); 0 = default set
uint64_t g_resChunks[32];   // resource-type -> chunks contributed (diagnostic)
uint64_t g_resStrings[32];

struct Out {
    size_t pieces = 0, apiPieces = 0, calls = 0, strings = 0, refs = 0;
    size_t distinctApis = 0;
    Hashes h;
    std::vector<std::string> strs;
    std::vector<std::string> refLines;   // --dump-refs output, filled per file
};

uint64_t SimOf(const std::map<uint64_t, double, std::less<>>& f)
{
    double v[64] = {};
    for (const auto& [k, w] : f) {
        const auto hk = simhash::detail::Token<uint32_t>::XxHash(k);   // hash the key, as the library does
        for (int b = 0; b < 64; ++b) v[b] += ((hk >> b) & 1) ? w : -w;
    }
    uint64_t r = 0;
    for (int b = 0; b < 64; ++b)
        if (v[b] >= 0) r |= uint64_t(1) << b;
    return r;
}

template <bool Is64>
Out Process(const std::vector<uint8_t>& buf, const libpe::PeFile& pe, uint64_t imageBase)
{
    const auto im = Imports2(pe, buf);
    std::vector<Sec> secs;
    for (const auto& s : pe.sections()) {
        Sec x;
        x.va = s.VirtualAddress;
        x.vsize = s.Misc.VirtualSize;
        x.ptr = s.PointerToRawData;
        x.raw = s.SizeOfRawData;
        x.exec = (s.Characteristics & 0x20000000) != 0;
        x.discardable = (s.Characteristics & 0x02000000) != 0;
        std::memcpy(x.name, s.Name, 8);
        auto eqName = [&](const char* n) {
            size_t l = std::strlen(n);
            if (l > 8) return false;
            for (size_t i = 0; i < l; ++i) {
                const char c = x.name[i];
                if (char(c >= 'A' && c <= 'Z' ? c + 32 : c) != n[i]) return false;
            }
            return x.name[l] == '\0' || l == 8;
        };
        x.isRsrc = eqName(".rsrc");
        x.isRdata = eqName(".rdata");
        x.isData = eqName(".data");
        secs.push_back(x);
    }
    const uint32_t sizeOfImage = U32(buf, (buf.size() >= 0x40 ? U32(buf, 0x3c) : 0) + 24 + 56);
    const auto secAllowed = [](const Sec& sc) {
        if (g_strSec == 1 || g_strSec == 3) return !sc.isRsrc;
        if (g_strSec == 2) return sc.isRdata || sc.isData;
        return true;
    };
    const auto secOfRva = [&](uint32_t rva) -> size_t {
        for (size_t k = 0; k < secs.size(); ++k) {
            const uint32_t extent = (std::max)(secs[k].vsize, secs[k].raw);
            if (rva >= secs[k].va && uint64_t(rva) < uint64_t(secs[k].va) + extent) return k;
        }
        return SIZE_MAX;
    };
    const auto fileOff = [&](uint32_t rva) -> size_t {
        const size_t k = secOfRva(rva);
        if (k == SIZE_MAX) return SIZE_MAX;
        const uint64_t off = uint64_t(rva - secs[k].va) + secs[k].ptr;
        return off + 1 < buf.size() ? size_t(off) : SIZE_MAX;
    };
    const auto inImportNames = [&](size_t off) {
        for (const auto& [lo, len] : im.nameRanges)
            if (off >= lo && off < size_t(lo) + len) return true;
        return false;
    };

    auto engine = simhash::disasm_engines[Is64 ? libpe::MachineType::Amd64 : libpe::MachineType::I386]();
    Out o;
    if (g_dumpRefs) {
        for (const auto& sc : secs) {
            char line[128];
            std::snprintf(line, sizeof(line), "T %s %08x %u %u %u", sc.name, sc.va, sc.vsize, sc.raw,
                          unsigned(sc.exec));
            o.refLines.emplace_back(line);
        }
    }
    std::vector<uint32_t> opcAllT, opcApiT;
    std::vector<std::vector<uint32_t>> apiSeq;
    std::vector<uint32_t> refs;            // referenced RVAs (code)
    std::set<uint32_t> dataTargets;        // RVAs referenced from data (pointers / RVA entries)

    // ---- pass 1 over executable sections: opcodes, api calls, code references ----
    for (const auto& sec : secs) {
        if (!sec.exec || !sec.raw || sec.ptr >= buf.size()) continue;
        const size_t n = (std::min<size_t>)(sec.raw, buf.size() - sec.ptr);
        const uint8_t* const sbase = buf.data() + sec.ptr;
        const auto code = simhash::detail::FindStartEndPos({ sbase, n });
        if (code.empty()) continue;
        std::array<uint8_t, simhash::MAX_INSTRUCTION_LENGTH> tail{};
        const uint8_t* const bufferEnd = sbase + n;
        const uint8_t* pos = code.data();
        const uint8_t* const end = pos + code.size();
        std::vector<uint8_t> opcodeSeq;
        std::vector<uint32_t> cur;
        size_t apiInPiece = 0;
        constexpr size_t MAXI = simhash::MAX_INSTRUCTION_LENGTH;
        size_t len = 0;
        const auto flushPiece = [&]() {
            if (!opcodeSeq.empty()) {
                const uint32_t tok = XXH32(opcodeSeq.data(), opcodeSeq.size(), 0);
                opcAllT.push_back(tok);
                if (apiInPiece > 0) {
                    opcApiT.push_back(tok);
                    ++o.apiPieces;
                }
                ++o.pieces;
                apiSeq.push_back(cur);
                cur.clear();
            }
            opcodeSeq.clear();
            apiInPiece = 0;
        };
        while (pos < end) {
            if (*pos == 0xCC) {
                flushPiece();
                len = 1;
                pos += 1;
                continue;
            }
            if (*pos == 0x90) {
                len = 1;
                pos += 1;
                continue;
            }
            std::span<const uint8_t> b{ pos, bufferEnd };
            if (static_cast<size_t>(bufferEnd - pos) < MAXI) {
                tail.fill(0x00);
                std::copy(pos, bufferEnd, tail.begin());
                b = tail;
            }
            const uint8_t* const q = b.data();
            len = engine->ldisasm(b);
            if (len == LDZ_ERR_CODE(UNDEFINED_INSTRUCTION)) len = 1;
            else if (len >= LDZ_ERR_CODE(INSUFFICIENT_BUFFER)) { len = 1; pos += 1; continue; }
            const uint32_t nextRva = sec.va + uint32_t(pos - sbase) + uint32_t(len);
            const auto tryCall = [&](uint32_t slotRva) {
                const auto it = im.slots.find(slotRva);
                if (it != im.slots.end()) {
                    ++o.calls;
                    ++apiInPiece;
                    cur.push_back(it->second);
                }
            };
            const auto resolveThunk = [&](uint32_t targetRva) {
                for (const auto& tsec : secs) {
                    const uint32_t extent = (std::max)(tsec.vsize, tsec.raw);
                    if (targetRva < tsec.va || uint64_t(targetRva) >= uint64_t(tsec.va) + extent) continue;
                    const uint64_t off = uint64_t(targetRva - tsec.va) + tsec.ptr;
                    if (off + 6 > buf.size()) return;
                    if (buf[off] != 0xFF || buf[off + 1] != 0x25) return;
                    uint32_t a2 = 0;
                    std::memcpy(&a2, buf.data() + off + 2, 4);
                    if constexpr (Is64) tryCall(uint32_t(targetRva + 6 + int32_t(a2)));
                    else tryCall(uint32_t(a2 - uint32_t(imageBase)));
                    return;
                }
            };
            if (len == 5 && (q[0] == 0xE8 || q[0] == 0xE9)) {
                int32_t disp = 0;
                std::memcpy(&disp, q + 1, 4);
                resolveThunk(uint32_t(nextRva + disp));
            } else if (len == 6 && q[0] == 0xFF && q[1] == 0x15) {
                uint32_t a2 = 0;
                std::memcpy(&a2, q + 2, 4);
                if constexpr (Is64) tryCall(uint32_t(nextRva + int32_t(a2)));
                else tryCall(uint32_t(a2 - uint32_t(imageBase)));
            } else if (len == 6 && q[0] == 0xFF && q[1] == 0x25) {
                uint32_t a2 = 0;
                std::memcpy(&a2, q + 2, 4);
                if constexpr (Is64) resolveThunk(uint32_t(nextRva + int32_t(a2)));
                else resolveThunk(uint32_t(a2 - uint32_t(imageBase)));
            }
            // code data references: rip-relative (x64) / absolute disp32 (x86)
            if (len >= 5) {
                for (const size_t imm : { size_t(0), size_t(1), size_t(2), size_t(4) }) {
                    if (len < imm + 5 || (q[len - imm - 5] & 0xC7) != 0x05) continue;
                    uint32_t tgt;
                    if constexpr (Is64) {
                        int32_t disp = 0;
                        std::memcpy(&disp, q + len - imm - 4, 4);
                        tgt = uint32_t(nextRva + disp);
                    } else {
                        std::memcpy(&tgt, q + len - imm - 4, 4);
                        if (tgt < imageBase || tgt - imageBase >= sizeOfImage) continue;
                        tgt = uint32_t(tgt - imageBase);
                    }
                    refs.push_back(tgt);
                }
            }
            const bool isRet = (q[0] == 0xC2 || q[0] == 0xC3);
            if (!isRet) opcodeSeq.push_back(q[0]);
            if (isRet) {
                flushPiece();
                pos += len;
                continue;
            }
            pos += len;
        }
        flushPiece();
    }
    std::ranges::sort(refs);
    refs.erase(std::unique(refs.begin(), refs.end()), refs.end());
    o.refs = refs.size();

    // ---- string targets from data ----
    if (g_strMode == 2) {
        // Base relocations give the exact locations of absolute pointers, so the
        // 8-byte heuristic pass is replaced by an O(#relocations) walk. RVA tables
        // (resources, TLS, load config) are base-independent and are not in .reloc,
        // so the 4-byte RVA pass remains for them. If the image has no usable
        // relocation directory, fall back to the 8-byte scan.
        const auto dirs = pe.dataDirectories();
        const bool haveReloc = dirs.size() > 5 && dirs[5].Size != 0;
        const uint32_t relRva = haveReloc ? dirs[5].VirtualAddress : 0;
        const uint32_t relSz = haveReloc ? dirs[5].Size : 0;
        bool usedReloc = false;
        if (haveReloc) {
            const size_t roff = fileOff(relRva);
            if (roff != SIZE_MAX) {
                size_t p = roff;
                const size_t rend = (std::min)(buf.size(), roff + relSz);
                while (p + 8 <= rend) {
                    const uint32_t page = U32(buf, p);
                    const uint32_t blk = U32(buf, p + 4);
                    if (blk < 8 || p + blk > rend) break;
                    const size_t cnt = (blk - 8) / 2;
                    for (size_t i = 0; i < cnt; ++i) {
                        const size_t eo = p + 8 + i * 2;
                        if (eo + 2 > rend) break;
                        const uint16_t e = uint16_t(buf[eo] | (uint16_t(buf[eo + 1]) << 8));
                        const unsigned type = e >> 12;
                        const uint32_t rva = page + (e & 0xFFFu);
                        const size_t vo = fileOff(rva);
                        if (vo == SIZE_MAX) continue;
                        if (type == 10) {          // IMAGE_REL_BASED_DIR64 (x64)
                            if (vo + 8 > buf.size()) continue;
                            uint64_t v = 0;
                            std::memcpy(&v, buf.data() + vo, 8);
                            if (v >= imageBase && v - imageBase < sizeOfImage) {
                                dataTargets.insert(uint32_t(v - imageBase));
                                usedReloc = true;
                            }
                        } else if (type == 3) {    // IMAGE_REL_BASED_HIGHLOW (x86)
                            if (vo + 4 > buf.size()) continue;
                            const uint32_t v = U32(buf, vo);
                            if (v >= imageBase && v - imageBase < sizeOfImage) {
                                dataTargets.insert(uint32_t(v - imageBase));
                                usedReloc = true;
                            }
                        }
                    }
                    p += blk;
                }
            }
        }
        for (const auto& sec : secs) {
            if (sec.exec || sec.discardable || sec.raw == 0 || sec.ptr >= buf.size() || !secAllowed(sec)) continue;
            const size_t n = (std::min<size_t>)(sec.raw, buf.size() - sec.ptr);
            if (!usedReloc) {
                for (size_t off = 0; off + 8 <= n; off += 8) {
                    uint64_t qq = 0;
                    std::memcpy(&qq, buf.data() + sec.ptr + off, 8);
                    if (qq >= imageBase && qq - imageBase < sizeOfImage) dataTargets.insert(uint32_t(qq - imageBase));
                }
            }
            for (size_t off = 0; off + 4 <= n; off += 4) {
                const uint32_t d = U32(buf, sec.ptr + off);
                if (d < sizeOfImage) dataTargets.insert(d);
            }
        }
    } else if (g_strMode == 0) {
        // reference behaviour: linear pointer / RVA scan over data sections
        for (const auto& sec : secs) {
            if (sec.exec || sec.discardable || sec.raw == 0 || sec.ptr >= buf.size() || !secAllowed(sec)) continue;
            const size_t n = (std::min<size_t>)(sec.raw, buf.size() - sec.ptr);
            for (size_t off = 0; off + 8 <= n; off += 8) {
                uint64_t qq = 0;
                std::memcpy(&qq, buf.data() + sec.ptr + off, 8);
                if (qq >= imageBase && qq - imageBase < sizeOfImage) dataTargets.insert(uint32_t(qq - imageBase));
            }
            for (size_t off = 0; off + 4 <= n; off += 4) {
                const uint32_t d = U32(buf, sec.ptr + off);
                if (d < sizeOfImage) dataTargets.insert(d);
            }
        }
    } else {
        // Code-rooted pointer-graph traversal. A string referenced only from a
        // data table is still reachable from code through that table, so walk the
        // graph breadth-first from the code references, bounded by depth and a
        // per-file budget. A value counts as a string target only if it resolves
        // into the image, lands in a non-executable section and starts a
        // printable run of at least four bytes.
        const size_t ptrSize = Is64 ? 8 : 4;
        const auto resolve = [&](uint64_t v) -> uint32_t {
            if (uint64_t(v) < sizeOfImage) return uint32_t(v);
            if (v >= imageBase && v - imageBase < sizeOfImage) return uint32_t(v - imageBase);
            return UINT32_MAX;
        };
        const auto pointsToString = [&](uint32_t trva) -> bool {
            const size_t tk = secOfRva(trva);
            if (tk == SIZE_MAX || secs[tk].exec) return false;
            const size_t toff = fileOff(trva);
            if (toff == SIZE_MAX) return false;
            const size_t avail = (std::min<size_t>)(secs[tk].raw, buf.size() - toff);
            size_t r = 0;
            while (r < avail && buf[toff + r] >= 0x20 && buf[toff + r] <= 0x7E) ++r;
            return r >= 4;
        };

        struct Node { uint32_t rva; int depth; };
        std::vector<Node> work;
        std::set<uint32_t> visited;
        size_t nodesBudget = 8192;
        size_t entriesBudget = 400000;
        for (const uint32_t rva : refs) {
            const size_t k = secOfRva(rva);
            if (k == SIZE_MAX || secs[k].exec) continue;
            work.push_back({ rva, 0 });
        }
        while (!work.empty() && nodesBudget && entriesBudget) {
            const Node node = work.back();
            work.pop_back();
            if (!visited.insert(node.rva).second) continue;
            --nodesBudget;
            const size_t base = fileOff(node.rva);
            if (base == SIZE_MAX) continue;
            for (const size_t sz : { ptrSize, size_t(4) }) {
                for (size_t i = 0; i < 512 && entriesBudget; ++i, --entriesBudget) {
                    if (base + (i + 1) * sz > buf.size()) break;
                    uint64_t v = 0;
                    std::memcpy(&v, buf.data() + base + i * sz, sz);
                    if (!v) break;
                    const uint32_t trva = resolve(v);
                    if (trva == UINT32_MAX) continue;
                    const size_t tk = secOfRva(trva);
                    if (tk == SIZE_MAX || secs[tk].exec) continue;
                    if (pointsToString(trva)) {
                        dataTargets.insert(trva);
                    } else if (node.depth < g_ptrDepth) {
                        work.push_back({ trva, node.depth + 1 });
                    }
                }
            }
        }
    }

    // ---- referenced strings: printable runs at referenced targets ----
    std::map<uint64_t, double, std::less<>> fstr;
    int curResType = -1;
    size_t resBudgetLeft = g_resBudget;
    const auto addStringChunks = [&](const std::string& t) {
        ++o.strings;
        if (g_dumpStrings && o.strs.size() < 1024)
            o.strs.push_back(t.size() > 128 ? t.substr(0, 128) : t);
        // a single very long printable run (resource blob, embedded data) would
        // otherwise contribute hundreds of thousands of 4-char chunks and swamp
        // the votes; keep the first KiB only
        constexpr size_t MAX_STRING_BYTES = 1024;
        size_t m = (std::min)(t.size(), MAX_STRING_BYTES) / 4;
        if (curResType >= 0 && curResType < 32) {
            // resources are supplementary evidence: bound their vote mass so
            // UI/manifest boilerplate cannot outweigh code-referenced strings
            const size_t want = m ? 2 * m - 1 : 0;
            if (want > resBudgetLeft) {
                resBudgetLeft = 0;
                return;
            }
            resBudgetLeft -= want;
            ++g_resStrings[curResType];
            g_resChunks[curResType] += want;
        }
        for (size_t i = 0; i < m; ++i) {
            uint32_t a = 0, b = 0;
            for (int k = 0; k < 4; ++k) {
                a |= uint32_t(uint8_t(t[i * 4 + k])) << (8 * k);
                b |= uint32_t(uint8_t(t[i * 4 + 4 + k])) << (8 * k);
            }
            ++fstr[a];
            if (i + 1 < m) ++fstr[(uint64_t(a) << 32) | b];
        }
    };
    {
        std::map<uint32_t, uint8_t> srcOf;   // 1 = code ref, 2 = data target
        for (const uint32_t r : refs) srcOf[r] |= 1;
        for (const uint32_t r : dataTargets) srcOf[r] |= 2;
        std::map<size_t, std::pair<size_t, size_t>> env;   // section -> [lo,hi) file offsets
        std::map<size_t, size_t> envN;
        for (const auto& [rva, src] : srcOf) {
            const size_t k = secOfRva(rva);
            if (k == SIZE_MAX || secs[k].exec || !secAllowed(secs[k])) continue;
            const size_t off = fileOff(rva);
            if (off == SIZE_MAX) continue;
            // nameRanges holds file offsets, not RVAs
            if (inImportNames(off)) continue;
            const size_t avail = (std::min<size_t>)(secs[k].raw, buf.size() - off);
            const auto run = [&](bool wide) {
                size_t r = 0;
                if (!wide) {
                    while (r < avail && buf[off + r] >= 0x20 && buf[off + r] <= 0x7E) ++r;
                } else {
                    while (r + 1 < avail && buf[off + r + 1] == 0 && buf[off + r] >= 0x20 && buf[off + r] <= 0x7E) r += 2;
                    r /= 2;
                }
                return r;
            };
            const size_t ra = run(false), rw = run(true);
            if (ra >= 4 || rw >= 4) {
                const size_t end = off + (std::max<size_t>)(ra, rw * 2);
                auto it = env.find(k);
                if (it == env.end()) env[k] = { off, end };
                else {
                    it->second.first = (std::min)(it->second.first, off);
                    it->second.second = (std::max)(it->second.second, end);
                }
                ++envN[k];
            }
            if (ra >= 4) {
                std::string t(reinterpret_cast<const char*>(buf.data() + off), ra);
                addStringChunks(t);
                if (g_dumpRefs) {
                    char line[128];
                    std::snprintf(line, sizeof(line), "R %s %08x %zu %c", secs[k].name, rva, ra,
                                  src == 3 ? 'b' : (src == 1 ? 'c' : 'd'));
                    o.refLines.emplace_back(line);
                }
            }
            if (rw >= 4) {
                std::string t;
                for (size_t j = 0; j < rw * 2; j += 2) t.push_back(char(buf[off + j]));
                addStringChunks(t);
                if (g_dumpRefs) {
                    char line[128];
                    std::snprintf(line, sizeof(line), "R %s %08x %zu %c", secs[k].name, rva, rw * 2,
                                  src == 3 ? 'b' : (src == 1 ? 'c' : 'd'));
                    o.refLines.emplace_back(line);
                }
            }
        }
        // true printable density inside each section's envelope: how much of the
        // span between the lowest and highest referenced string is text itself
        if (g_dumpRefs) {
            for (const auto& [k, se] : env) {
                if (envN[k] < 2 || se.second <= se.first) continue;
                const size_t len = se.second - se.first;
                std::vector<uint8_t> cov(len, 0);
                const size_t base = se.first;
                for (size_t p = 0; p < len;) {
                    size_t r = 0;
                    while (p + r < len && buf[base + p + r] >= 0x20 && buf[base + p + r] <= 0x7E) ++r;
                    if (r >= 4) std::fill(cov.begin() + p, cov.begin() + p + r, uint8_t(1));
                    p += (r ? r : 1);
                }
                for (size_t p = 0; p + 1 < len;) {
                    size_t r = 0;
                    while (p + r + 1 < len && buf[base + p + r + 1] == 0 &&
                           buf[base + p + r] >= 0x20 && buf[base + p + r] <= 0x7E) r += 2;
                    if (r / 2 >= 4) std::fill(cov.begin() + p, cov.begin() + p + r, uint8_t(1));
                    p += (r ? r : 1);
                }
                const size_t covered = std::count(cov.begin(), cov.end(), uint8_t(1));
                char line[160];
                std::snprintf(line, sizeof(line), "D %s %08x %zu %zu %zu", secs[k].name,
                              secs[k].va + uint32_t(base - secs[k].ptr), len, covered, envN[k]);
                o.refLines.emplace_back(line);
            }
        }
    }

    // ---- structured resource strings ----
    // .rsrc is an IMAGE_RESOURCE_DIRECTORY tree, so text resources are read from
    // their data entries instead of being found by a linear pointer scan. Icons,
    // bitmaps and other binary types are skipped entirely.
    if (g_strSec == 3) {
        const auto dirsR = pe.dataDirectories();
        if (dirsR.size() > 2 && dirsR[2].Size) {
            const size_t rsrcOff = fileOff(dirsR[2].VirtualAddress);
            if (rsrcOff != SIZE_MAX) {
                const auto rd16 = [&](size_t o) { return size_t(buf[o]) | (size_t(buf[o + 1]) << 8); };
                const auto addRun = [&](size_t off, size_t end) {
                    for (size_t p = off; p < end;) {
                        size_t r = 0;
                        while (p + r < end && buf[p + r] >= 0x20 && buf[p + r] <= 0x7E) ++r;
                        if (r >= 4) addStringChunks(std::string(reinterpret_cast<const char*>(buf.data() + p), r));
                        p += (r ? r : 1);
                    }
                    for (size_t p = off; p + 1 < end;) {
                        size_t r = 0;
                        while (p + r + 1 < end && buf[p + r + 1] == 0 && buf[p + r] >= 0x20 && buf[p + r] <= 0x7E) r += 2;
                        if (r / 2 >= 4) {
                            std::string t;
                            for (size_t j = 0; j < r; j += 2) t.push_back(char(buf[p + j]));
                            addStringChunks(t);
                        }
                        p += (r ? r : 1);
                    }
                };
                const auto extractRes = [&](uint32_t type, size_t off, size_t size) {
                    if (type >= 32 || !(g_resTypes & (1u << type))) return;
                    const size_t end = off + size;
                    const int prevType = curResType;
                    curResType = int(type);
                    struct Restore { int& r; int v; ~Restore() { r = v; } } restore{curResType, prevType};
                    if (type == 6) {          // RT_STRING: blocks of 16 length-prefixed UTF-16 strings
                        size_t p = off;
                        for (unsigned k = 0; k < 4096 && p + 2 <= end; ++k) {
                            const size_t len = rd16(p);
                            p += 2;
                            if (len == 0) continue;
                            if (p + len * 2 > end) break;
                            std::string t;
                            t.reserve(len);
                            for (size_t j = 0; j < len; ++j) t.push_back(char(buf[p + j * 2]));
                            addStringChunks(t);
                            p += len * 2;
                        }
                        return;
                    }
                    if (type == 11) {         // RT_MESSAGETABLE
                        if (off + 4 > end) return;
                        const uint32_t nBlocks = U32(buf, off);
                        for (uint32_t b = 0; b < nBlocks && b < 4096; ++b) {
                            const size_t be = off + 4 + size_t(b) * 12;
                            if (be + 12 > end) break;
                            const uint32_t moff = U32(buf, be + 8);
                            if (off + moff + 2 > end) continue;
                            const size_t len = rd16(off + moff);
                            const size_t s = off + moff + 2;
                            if (len == 0 || s + len * 2 > end) continue;
                            std::string t;
                            for (size_t j = 0; j < len; ++j) t.push_back(char(buf[s + j * 2]));
                            addStringChunks(t);
                        }
                        return;
                    }
                    // text-bearing templates and data blobs
                    if (type == 16 || type == 24 || type == 5 || type == 4)   // VERSION, MANIFEST, DIALOG, MENU
                        addRun(off, end);
                };
                std::set<size_t> visitedDirs;
                size_t entryBudget = 200000;
                std::function<void(size_t, int, uint32_t)> walk = [&](size_t dirOff, int level, uint32_t type) {
                    if (level > 4 || entryBudget == 0 || dirOff + 16 > buf.size()) return;
                    if (!visitedDirs.insert(dirOff).second) return;   // malformed tree: cycle guard
                    const size_t nNamed = rd16(dirOff + 12);
                    const size_t nId = rd16(dirOff + 14);
                    for (size_t i = 0; i < nNamed + nId && i < 4096; ++i) {
                        if (entryBudget == 0) return;
                        --entryBudget;
                        const size_t e = dirOff + 16 + i * 8;
                        if (e + 8 > buf.size()) break;
                        const uint32_t nameField = U32(buf, e);
                        const uint32_t offField = U32(buf, e + 4);
                        if (offField & 0x80000000u) {
                            if (level == 0 && (nameField & 0x80000000u)) continue;   // named type: skip
                            walk(rsrcOff + (offField & 0x7FFFFFFFu), level + 1,
                                 level == 0 ? nameField : type);
                        } else {
                            const size_t de = rsrcOff + offField;
                            if (de + 16 > buf.size()) continue;
                            const uint32_t dataRva = U32(buf, de);
                            const uint32_t dataSize = U32(buf, de + 4);
                            const size_t dOff = fileOff(dataRva);
                            if (dOff == SIZE_MAX) continue;
                            extractRes(type, dOff,
                                       (std::min)(size_t(dataSize), (std::min)(buf.size() - dOff, size_t(4u << 20))));
                        }
                    }
                };
                walk(rsrcOff, 0, 0);
            }
        }
    }

    if (g_dfCount) {
        for (const auto& [k, c] : fstr) ++g_df[k];
        ++g_dfFiles;
    }
    if (g_idfOn) {
        for (auto& [k, c] : fstr) {
            const auto it = g_w.find(k);
            const float w = (it != g_w.end()) ? it->second : g_idfDefault;
            c *= w;
        }
    }
    o.h.str = SimOf(fstr);

    // ---- opc hashes (1-gram w1, 2-gram w2, keys hashed) ----
    const auto opcHash = [](const std::vector<uint32_t>& t) {
        std::map<uint64_t, double, std::less<>> f;
        for (size_t i = 0; i < t.size(); ++i) {
            ++f[simhash::detail::Token<uint32_t>::XxHash(uint64_t(t[i]))];
            if (i + 1 < t.size()) ++f[simhash::detail::Token<uint32_t>::XxHash((uint64_t(t[i]) << 32) | t[i + 1])];
        }
        return SimOf(f);
    };
    o.h.opcAll = opcHash(opcAllT);
    o.h.opcApi = opcHash(opcApiT);

    // ---- api hash: per-function adjacent ordered 2-grams ----
    {
        std::map<uint64_t, double, std::less<>> f;
        for (const auto& fn : apiSeq)
            for (size_t i = 0; i + 1 < fn.size(); ++i) {
                if (fn[i] == fn[i + 1]) continue;
                ++f[simhash::detail::Token<uint32_t>::XxHash((uint64_t(fn[i]) << 32) | fn[i + 1])];
            }
        std::set<uint32_t> apis;
        for (const auto& fn : apiSeq)
            for (const auto t : fn) apis.insert(t);
        o.distinctApis = apis.size();
        o.h.api = f.empty() ? 0 : SimOf(f);
    }
    return o;
}

struct Loaded {
    std::vector<uint8_t> buf;
    uint64_t imageBase = 0;
    bool is64 = false;
    bool ok = false;
    const char* err = "";
};

Loaded Load(const char* path)
{
    Loaded L;
    L.err = "load failed";
    std::ifstream f(path, std::ios::binary);
    L.buf.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (L.buf.size() < 0x40) { L.err = "too small"; return L; }
    libpe::MachineType mt = libpe::MachineType::Unknown;
    try {
        libpe::PeFile probe{ gsl::span<const uint8_t>{ L.buf.data(), L.buf.size() } };
        mt = probe.machineType();
    } catch (const std::exception& ex) { L.err = ex.what(); return L; }
    if (mt == libpe::MachineType::Amd64) L.is64 = true;
    else if (mt != libpe::MachineType::I386) { L.err = "not x86/x64"; return L; }
    const size_t e = U32(L.buf, 0x3c);
    if (L.is64) std::memcpy(&L.imageBase, L.buf.data() + e + 24 + 24, 8);
    else L.imageBase = U32(L.buf, e + 24 + 28);
    L.ok = true;
    return L;
}

Out ProcessLoaded(const Loaded& L)
{
    libpe::PeFile pe{ gsl::span<const uint8_t>{ L.buf.data(), L.buf.size() } };
    if (L.is64) return Process<true>(L.buf, pe, L.imageBase);
    return Process<false>(L.buf, pe, L.imageBase);
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) return 2;
    for (int i = 2; i < argc; ++i) {
        if (std::strcmp(argv[i], "--strtargets=ptr") == 0) g_strMode = 1;
        else if (std::strcmp(argv[i], "--strtargets=reloc") == 0) g_strMode = 2;
        else if (std::strncmp(argv[i], "--ptr-depth=", 12) == 0) g_ptrDepth = std::atoi(argv[i] + 12);
        else if (std::strcmp(argv[i], "--dump-strings") == 0) g_dumpStrings = true;
        else if (std::strcmp(argv[i], "--df-count") == 0) g_dfCount = true;
        else if (std::strncmp(argv[i], "--res-budget=", 13) == 0) g_resBudget = size_t(std::strtoull(argv[i] + 13, nullptr, 10));
        else if (std::strcmp(argv[i], "--resstats") == 0) g_resStats = true;
        else if (std::strcmp(argv[i], "--dump-refs") == 0) g_dumpRefs = true;
        else if (std::strncmp(argv[i], "--res-types=", 12) == 0) {
            for (const char* p = argv[i] + 12; *p; ++p) {
                if (*p == ',') continue;
                if (*p < '0' || *p > '9') { std::fprintf(stderr, "bad --res-types\n"); return 2; }
                unsigned t = 0;
                while (*p >= '0' && *p <= '9') t = t * 10 + unsigned(*p++ - '0');
                if (t < 32) g_resTypes |= 1u << t;
                --p;
            }
        }
        else if (std::strncmp(argv[i], "--df-out=", 9) == 0) g_dfOut = argv[i] + 9;
        else if (std::strcmp(argv[i], "--strsec=norsrc") == 0) g_strSec = 1;
        else if (std::strcmp(argv[i], "--strsec=rddata") == 0) g_strSec = 2;
        else if (std::strcmp(argv[i], "--strsec=rsrcstruct") == 0) g_strSec = 3;
        else if (std::strncmp(argv[i], "--idf=", 6) == 0) {
            std::ifstream idfFile(argv[i] + 6);
            uint64_t N = 0;
            idfFile >> N;
            // Weight by relative document frequency: a block present in 1% of the
            // corpus is neutral (1.0); common boilerplate is suppressed towards
            // 0.05; rarer blocks stay at 1.0. Normalising by the median idf does
            // not work here because most blocks occur in exactly one sample.
            uint64_t key = 0; unsigned df = 0;
            while (N && idfFile >> std::hex >> key >> std::dec >> df) {
                const float rel = float(df) / float(N);
                float w = (rel > 0.0f) ? std::sqrt(0.01f / rel) : 1.0f;
                w = (std::max)(0.05f, (std::min)(1.0f, w));
                g_w[key] = w;
            }
            g_idfDefault = 1.0f;   // unseen blocks are treated as rare
            g_idfOn = g_w.size() > 0;
        }
    }
    // default structured-resource set: STRING, MSGTABLE, VERSION, MANIFEST, DIALOG, MENU
    if (g_resTypes == 0) g_resTypes = (1u << 4) | (1u << 5) | (1u << 6) | (1u << 11) | (1u << 16) | (1u << 24);
    std::ifstream lf(argv[1]);
    std::string path;
    while (std::getline(lf, path)) {
        if (path.empty()) continue;
        std::string name = path;
        const auto sp = name.find_last_of('/');
        if (sp != std::string::npos) name = name.substr(sp + 1);
        try {
            const Loaded L = Load(path.c_str());
            if (!L.ok) {
                std::printf("%s - - - - 0 0 0 0 0 SKIP %s\n", name.c_str(), L.err);
                std::fflush(stdout);
                continue;
            }
            const Out o = ProcessLoaded(L);
            std::printf("%s %016llx %016llx %016llx %016llx %zu %zu %zu %zu %zu OK\n", name.c_str(),
                        (unsigned long long)o.h.opcAll, (unsigned long long)o.h.opcApi, (unsigned long long)o.h.str,
                        (unsigned long long)o.h.api, o.pieces, o.apiPieces, o.strings, o.distinctApis, o.calls);
            if (g_dumpRefs) {
                for (const auto& r : o.refLines)
                    std::printf("%s %s\n", name.c_str(), r.c_str());
            }
            if (g_dumpStrings) {
                std::printf("S %s", name.c_str());
                for (const auto& t : o.strs) std::printf("\x1f%s", t.c_str());
                std::printf("\n");
            }
        } catch (const std::exception& ex) {
            std::printf("%s - - - - 0 0 0 0 0 ERR %s\n", name.c_str(), ex.what());
        } catch (...) {
            std::printf("%s - - - - 0 0 0 0 0 ERR unknown\n", name.c_str());
        }
        std::fflush(stdout);
    }
    if (g_dfCount && !g_dfOut.empty()) {
        std::ofstream out(g_dfOut);
        out << g_dfFiles << "\n";
        for (const auto& [k, c] : g_df) out << std::hex << k << std::dec << " " << c << "\n";
        std::fprintf(stderr, "df: %zu keys over %llu files -> %s\n", g_df.size(),
                     (unsigned long long)g_dfFiles, g_dfOut.c_str());
    }
    if (g_resStats) {
        static const char* kRes[25] = {"-", "CURSOR", "BITMAP", "ICON", "MENU", "DIALOG",
                                       "STRING", "FONTDIR", "FONT", "ACCEL", "RCDATA",
                                       "MSGTABLE", "GRPCURSOR", "?", "GRPICON", "?",
                                       "VERSION", "DLGINCLUDE", "?", "PLUGPLAY", "VXD",
                                       "ANICURSOR", "ANIICON", "HTML", "MANIFEST"};
        std::fprintf(stderr, "res: type strings chunks\n");
        for (int t = 1; t < 32; ++t)
            if (g_resStrings[t] || g_resChunks[t])
                std::fprintf(stderr, "res: %2d %-10s %10llu %12llu\n", t,
                             t < 25 ? kRes[t] : "?", (unsigned long long)g_resStrings[t],
                             (unsigned long long)g_resChunks[t]);
    }
}
