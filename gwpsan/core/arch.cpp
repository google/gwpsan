// Copyright 2024 The GWPSan Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "gwpsan/core/arch.h"

#include "gwpsan/base/common.h"
#include "gwpsan/base/log.h"
#include "gwpsan/base/span.h"

namespace gwpsan {

SAN_USED LogBuf MemAccess::ToString() const {
  LogBuf buf;
  return buf.Append("%s 0x%zx/%zu at 0x%zx%s", TypeAsString(), *addr, *size, pc,
                    is_use ? " (use)" : "");
}

const char* MemAccess::TypeAsString() const {
  if (is_atomic.value_or(false)) {
    if (is_read && is_write)
      return "Read-Write (atomic)";
    if (is_read)
      return "Read (atomic)";
    if (is_write)
      return "Write (atomic)";
  } else {
    if (is_read && is_write)
      return "Read-Write";
    if (is_read)
      return "Read";
    if (is_write)
      return "Write";
  }
  SAN_BUG("unhandled type");
}

bool MemAccess::operator==(const MemAccess& other) const {
  return pc == other.pc && addr == other.addr && size == other.size &&
         is_read == other.is_read && is_write == other.is_write &&
         is_use == other.is_use && is_atomic == other.is_atomic;
}

Span<MemAccess> MergeAccesses(Span<MemAccess> a) {
  // First, merge accesses to the same addr/size. Then, merge adjacent accesses
  // of the same type. Doing it in one loop may prevent some merging.
  // Maybe it may be faster if we sort by address, but we assume N is small.
  uptr n = a.size();
  for (sptr i = n - 1; i >= 0; i--) {
    for (sptr j = i - 1; j >= 0; j--) {
      SAN_DCHECK_EQ(a[i].pc, a[j].pc);
      if (a[i].addr == a[j].addr && a[i].size == a[j].size) {
        a[j].is_read |= a[i].is_read;
        a[j].is_write |= a[i].is_write;
        a[j].is_use |= a[i].is_use;
        if (a[i].is_atomic)
          a[j].is_atomic = a[j].is_atomic.value_or(false) || *a[i].is_atomic;
        a[i] = a[--n];
        break;
      }
    }
  }
  for (sptr i = n - 1; i >= 0; i--) {
    for (sptr j = i - 1; j >= 0; j--) {
      if (max(a[i].addr, a[j].addr) <=
              min(a[i].addr + a[i].size, a[j].addr + a[j].size) &&
          a[i].is_read == a[j].is_read && a[j].is_write == a[j].is_write &&
          a[i].is_use == a[j].is_use && a[j].is_atomic == a[j].is_atomic) {
        auto addr = min(a[j].addr, a[i].addr);
        a[j].size = max(a[j].addr + a[j].size, a[i].addr + a[i].size) - addr;
        a[j].addr = addr;
        a[i] = a[--n];
        break;
      }
    }
  }
  return {a.data(), n};
}

}  // namespace gwpsan
