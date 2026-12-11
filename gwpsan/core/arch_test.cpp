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

#include <vector>

#include "gtest/gtest.h"
#include "gwpsan/base/common.h"
#include "gwpsan/base/printf.h"
#include "gwpsan/base/units.h"

namespace gwpsan {
namespace {

void Dump(const char* name, const std::vector<MemAccess>& accesses) {
  Printf("%s:", name);
  for (const auto& a : accesses)
    Printf(" %s", &a.ToString());
  Printf("\n");
}

TEST(MergeMemAccesses, Test) {
  struct Test {
    std::vector<MemAccess> in;
    std::vector<MemAccess> out;
  };
  // clang-format off
  Test tests[] = {
    // Merge accesses to the same memory.
    {{
      MemAccess{0, Addr(0x100), ByteSize(10), {}, true, false, false},
      MemAccess{0, Addr(0x100), ByteSize(10), {}, false, true, false},
    }, {
      MemAccess{0, Addr(0x100), ByteSize(10), {}, true, true, false},
    }},
    {{
      MemAccess{0, Addr(0x100), ByteSize(10), {}, true, false, false},
      MemAccess{0, Addr(0x100), ByteSize(20), {}, false, true, false},
      MemAccess{0, Addr(0x100), ByteSize(10), {}, true, false, true},
    }, {
      MemAccess{0, Addr(0x100), ByteSize(10), {}, true, false, true},
      MemAccess{0, Addr(0x100), ByteSize(20), {}, false, true, false},
    }},
    // Merge adjacent accesses of the same type.
    {{
      MemAccess{0, Addr(0x100), ByteSize(4), {}, true, false, false},
      MemAccess{0, Addr(0x104), ByteSize(4), {}, true, false, false},
      MemAccess{0, Addr(0x108), ByteSize(4), {}, true, false, false},
    }, {
      MemAccess{0, Addr(0x100), ByteSize(12), {}, true, false, false},
    }},
    {{
      MemAccess{0, Addr(0x100), ByteSize(10), {}, true, false, false},
      MemAccess{0, Addr(0x102), ByteSize(14), {}, true, false, false},
    }, {
      MemAccess{0, Addr(0x100), ByteSize(16), {}, true, false, false},
    }},
    {{
      MemAccess{0, Addr(0x100), ByteSize(10), {}, true, false, false},
      MemAccess{0, Addr(0x102), ByteSize(8), {}, true, false, false},
    }, {
      MemAccess{0, Addr(0x100), ByteSize(10), {}, true, false, false},
    }},
    // Different types shouldn't be merged.
    {{
      MemAccess{0, Addr(0x100), ByteSize(4), {}, true, false, false},
      MemAccess{0, Addr(0x104), ByteSize(4), {}, false, true, false},
    }},
    // Merge both size and type.
    {{
      MemAccess{0, Addr(0x100), ByteSize(1), {}, true, false, false},
      MemAccess{0, Addr(0x101), ByteSize(1), {}, true, false, false},
      MemAccess{0, Addr(0x100), ByteSize(1), {}, false, true, false},
      MemAccess{0, Addr(0x101), ByteSize(1), {}, false, true, false},
    }, {
      MemAccess{0, Addr(0x100), ByteSize(2), {}, true, true, false},
    }},
    {{
      MemAccess{0, Addr(0x100), ByteSize(1), {}, true, false, false},
      MemAccess{0, Addr(0x100), ByteSize(1), {}, false, true, false},
      MemAccess{0, Addr(0x101), ByteSize(1), {}, true, false, false},
      MemAccess{0, Addr(0x101), ByteSize(1), {}, false, true, false},
    }, {
      MemAccess{0, Addr(0x100), ByteSize(2), {}, true, true, false},
    }},
  };
  // clang-format on
  for (auto& test : tests) {
    if (test.out.empty())
      test.out = test.in;
    Dump("input ", test.in);
    test.in.resize(MergeAccesses(test.in).size());
    Dump("output", test.in);
    Dump("expect", test.out);
    if (test.in != test.out)
      ADD_FAILURE();
  }
}

}  // namespace
}  // namespace gwpsan
