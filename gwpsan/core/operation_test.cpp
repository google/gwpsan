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

#include "gwpsan/core/operation.h"

#include <ios>

#include "gtest/gtest.h"
#include "gwpsan/base/common.h"
#include "gwpsan/core/arch.h"
#include "gwpsan/core/instruction.h"

namespace gwpsan {
namespace {

TEST(Operation, TableTest) {
  struct Test {
    OpRef op;
    uptr val0;
    uptr val1;
    uptr res;
    uptr compute_flags;
    uptr expected_flags;
  };
  // clang-format off
  Test tests[] = {
      {OpOr,   0,        0,      0},
      {OpOr,   0xab00,   0x00cd, 0xabcd},
      {OpOr,   0x0f0f,   0x00ff, 0x0fff},

      {OpAnd,  0,        0xffff, 0},
      {OpAnd,  0xab00,   0x00cd, 0},
      {OpAnd,  0x0f0f,   0x00ff, 0x000f},
  };
  // clang-format on
  for (auto test : tests) {
    OpArgs src;
    src[0] = {test.val0};
    src[1] = {test.val1};
    Word res = test.op(src[0], src[1]);
    if (res.val != test.res)
      GTEST_FAIL() << std::hex << std::showbase << test.op.Name() << "("
                   << test.val0 << ", " << test.val1 << ") = " << res.val
                   << ", expected " << test.res;
    if (!test.compute_flags)
      continue;
    RegArg dst(kSP);
    ImmArg arg0(test.val0);
    ImmArg arg1(test.val1);
    Instr instr(0, test.op, &dst, {&arg0, &arg1});
    Instr::Flags flags{test.compute_flags};
    uptr got_flags = test.op.ComputeFlags(instr, flags, res, src);
    if (got_flags != test.expected_flags) {
      GTEST_FAIL() << std::hex << std::showbase << test.op.Name() << "("
                   << test.val0 << ", " << test.val1 << ") = " << res.val
                   << ", got flags " << got_flags << ", expected "
                   << test.expected_flags;
    }
  }
}

}  // namespace
}  // namespace gwpsan
