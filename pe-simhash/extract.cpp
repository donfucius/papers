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
#include <cstring>
#include <fstream>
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
    std::vector<std::pair<uint32_t, uint32_t>> nameRanges;            // [rva, rva+len) of import names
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
            im.nameRanges.push_back({ uint32_t(nm + 2 - buf.data()), n });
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

struct Out {
    size_t pieces = 0, apiPieces = 0, calls = 0, strings = 0, refs = 0;
    size_t distinctApis = 0;
    Hashes h;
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
        secs.push_back(x);
    }
    const uint32_t sizeOfImage = U32(buf, (buf.size() >= 0x40 ? U32(buf, 0x3c) : 0) + 24 + 56);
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
    const auto inImportNames = [&](uint32_t rva) {
        for (const auto& [lo, len] : im.nameRanges)
            if (rva >= lo && rva < lo + len) return true;
        return false;
    };

    auto engine = simhash::disasm_engines[Is64 ? libpe::MachineType::Amd64 : libpe::MachineType::I386]();
    Out o;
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

    // ---- data pointer / RVA scan over non-executable, non-discardable sections ----
    for (const auto& sec : secs) {
        if (sec.exec || sec.discardable || sec.raw == 0 || sec.ptr >= buf.size()) continue;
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

    // ---- referenced strings: printable runs at referenced targets ----
    std::map<uint64_t, double, std::less<>> fstr;
    const auto addStringChunks = [&](const std::string& t) {
        ++o.strings;
        const size_t m = t.size() / 4;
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
        std::set<uint32_t> allRefs(refs.begin(), refs.end());
        allRefs.insert(dataTargets.begin(), dataTargets.end());
        for (const uint32_t rva : allRefs) {
            if (inImportNames(rva)) continue;
            const size_t k = secOfRva(rva);
            if (k == SIZE_MAX || secs[k].exec) continue;
            const size_t off = fileOff(rva);
            if (off == SIZE_MAX) continue;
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
            if (ra >= 4) {
                std::string t(reinterpret_cast<const char*>(buf.data() + off), ra);
                addStringChunks(t);
            }
            if (rw >= 4) {
                std::string t;
                for (size_t j = 0; j < rw * 2; j += 2) t.push_back(char(buf[off + j]));
                addStringChunks(t);
            }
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
        } catch (const std::exception& ex) {
            std::printf("%s - - - - 0 0 0 0 0 ERR %s\n", name.c_str(), ex.what());
        } catch (...) {
            std::printf("%s - - - - 0 0 0 0 0 ERR unknown\n", name.c_str());
        }
        std::fflush(stdout);
    }
}
