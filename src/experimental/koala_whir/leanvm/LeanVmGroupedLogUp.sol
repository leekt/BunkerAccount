// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {KoalaBearExt5 as EF} from "../field/KoalaBearExt5.sol";
import {KoalaBearPackedField as Packed} from "../field/KoalaBearPackedField.sol";
import {LeanVmAir as Air} from "./LeanVmAir.sol";
import {LeanVmPolynomial as Poly} from "./LeanVmPolynomial.sol";
import {LeanVmPackedPolynomial as PackedPoly} from "./LeanVmPackedPolynomial.sol";

/// @dev Group kinds are memory, bytecode, execution, extension operations and Poseidon.
/// All values are canonical packed quintic elements authenticated by the enclosing PCS.
library LeanVmGroupedLogUp {
    using {EF.add, EF.sub, EF.mulBase, EF.square, Packed.mul} for uint256;
    uint256 internal constant ONE = uint256(1) << 224;

    struct Layout {
        uint256[5] heights;
        uint256[5] order;
        uint256[5] helperOffsets;
        uint256[3] tableOffsets;
        uint256 maximum;
        uint256 memoryLog;
        uint256 bytecodeLog;
        uint256 variables;
    }

    struct Challenges {
        uint256 gamma;
        uint256[] betaEq;
        uint256[] equality;
        uint256 alpha;
        uint256 balance;
    }

    struct Claims {
        uint256[][5] values;
        uint256[][5] points;
    }

    function columns(uint256 table) internal pure returns (uint256) {
        return table == 0 ? 20 : (table == 1 ? 29 : 110);
    }

    function shifts(uint256 table) internal pure returns (uint256) {
        return table == 0 ? 2 : (table == 1 ? 13 : 0);
    }

    function groups(uint256 kind) internal pure returns (uint256) {
        return kind == 3 ? 2 : (kind == 4 ? 5 : 1);
    }

    function helperStart(uint256 kind) internal pure returns (uint256) {
        return kind < 2 ? 16 : columns(kind - 2);
    }

    function claimCount(uint256 kind) internal pure returns (uint256) {
        return helperStart(kind) + 5 * groups(kind) + (kind < 2 ? 0 : shifts(kind - 2));
    }

    function max(uint256 a, uint256 b) private pure returns (uint256) {
        return a > b ? a : b;
    }

    error InvalidLayout();

    function layout(uint256[] memory dimensions, uint256 bytecodeLog, uint256 variables)
        internal
        pure
        returns (Layout memory out)
    {
        out.memoryLog = dimensions[1];
        out.bytecodeLog = bytecodeLog;
        out.variables = variables;
        if (out.memoryLog < 16 || out.memoryLog > 26 || bytecodeLog < 8 || bytecodeLog > 22) revert InvalidLayout();
        unchecked {
            out.heights[0] = out.memoryLog - 3;
            out.heights[1] = bytecodeLog - 3;
            uint256 maximumTable;
            for (uint256 table; table < 3; ++table) {
                uint256 h = dimensions[table + 2];
                if (h < 8 || h > (table == 0 ? 26 : 22)) revert InvalidLayout();
                out.heights[table + 2] = h;
                maximumTable = max(maximumTable, h);
            }
            if (out.memoryLog < max(maximumTable, bytecodeLog)) revert InvalidLayout();
            for (uint256 i; i < 5; ++i) {
                out.order[i] = i;
            }
            for (uint256 i; i < 5; ++i) {
                for (uint256 j = i + 1; j < 5; ++j) {
                    uint256 a = out.order[i];
                    uint256 b = out.order[j];
                    if (out.heights[b] > out.heights[a] || (out.heights[a] == out.heights[b] && b < a)) {
                        out.order[i] = b;
                        out.order[j] = a;
                    }
                }
            }
            out.maximum = out.heights[out.order[0]];
            uint256 helperOffset;
            uint256 tableOffset = (uint256(2) << out.memoryLog) + (uint256(1) << max(maximumTable, bytecodeLog));
            for (uint256 i; i < 5; ++i) {
                uint256 kind = out.order[i];
                uint256 h = out.heights[kind];
                out.helperOffsets[kind] = helperOffset;
                helperOffset += (5 * groups(kind)) << h;
                if (kind >= 2) {
                    out.tableOffsets[kind - 2] = tableOffset;
                    tableOffset += columns(kind - 2) << h;
                }
            }
            if (variables == 0 || variables >= 32 || helperOffset > uint256(1) << variables) revert InvalidLayout();
            if (tableOffset <= uint256(1) << (variables - 1) || tableOffset > uint256(1) << variables) {
                revert InvalidLayout();
            }
        }
    }

    function eqValues(uint256[] memory point) internal pure returns (uint256[] memory out) {
        uint256 pLen = point.length;
        out = new uint256[](uint256(1) << pLen);
        if (pLen == 0) {
            out[0] = ONE;
            return out;
        }
        unchecked {
            out[0] = ONE.sub(point[0]);
            out[1] = point[0];
            uint256 size = 2;
            for (uint256 i = 1; i < pLen; ++i) {
                uint256 pi = point[i];
                for (uint256 j = size; j != 0; --j) {
                    uint256 prev = out[j - 1];
                    uint256 right = prev.mul(pi);
                    out[2 * j - 2] = prev.sub(right);
                    out[2 * j - 1] = right;
                }
                size <<= 1;
            }
        }
    }

    /// @dev Evaluates `sum_{i=0}^{n-1} 2^(n-1-i) * point[i]` in 64-bit SWAR even/odd lanes
    /// with a single `mod M` per lane at the end (exact for all `n <= 32` since `(2^32-1)*(p-1) < 2^63`).
    function integerMle(uint256[] memory point) private pure returns (uint256 out) {
        uint256 n = point.length;
        if (n == 0) return 0;
        assembly ("memory-safe") {
            let M := 0x7f000001
            let maskE := 0xffffffff00000000ffffffff00000000ffffffff
            let maskO := 0xffffffff00000000ffffffff
            let laneMask := 0xffffffffffffffff
            let ptr := add(point, 32)
            let end := add(ptr, shl(5, n))
            let sumE := 0
            let sumO := 0
            for {} lt(ptr, end) { ptr := add(ptr, 32) } {
                let c := mload(ptr)
                sumE := add(shl(1, sumE), and(shr(96, c), maskE))
                sumO := add(shl(1, sumO), and(shr(128, c), maskO))
            }
            out := or(
                or(
                    or(shl(224, mod(shr(128, sumE), M)), shl(192, mod(shr(64, sumO), M))),
                    or(
                        shl(160, mod(and(shr(64, sumE), laneMask), M)),
                        shl(128, mod(and(sumO, laneMask), M))
                    )
                ),
                shl(96, mod(and(sumE, laneMask), M))
            )
        }
    }

    /// @dev Multiply canonical packed Ext5 element by X in F_p[X]/(X^5 + X^2 - 1):
    /// (a0, a1, a2, a3, a4) * X = (a4, a0, a1 - a4, a2, a3).
    function _mulX(uint256 a) private pure returns (uint256 out) {
        assembly ("memory-safe") {
            let a4 := and(shr(96, a), 0xffffffff)
            let a1 := and(shr(192, a), 0xffffffff)
            let new2 := sub(a1, a4)
            if lt(a1, a4) { new2 := add(new2, 0x7f000001) }
            // Shift (a0, a1, a2, a3) right by 32 bits into (lane1, lane2, lane3, lane4),
            // place a4 at lane0, and replace lane2 with new2.
            let shifted := and(shr(32, a), 0x00000000ffffffff00000000ffffffffffffffff000000000000000000000000)
            out := or(or(shl(224, a4), shl(160, new2)), shifted)
        }
    }

    function helper(uint256[] memory values, uint256 start) private pure returns (uint256 out) {
        unchecked {
            out = values[start + 4];
            out = values[start + 3].add(_mulX(out));
            out = values[start + 2].add(_mulX(out));
            out = values[start + 1].add(_mulX(out));
            out = values[start].add(_mulX(out));
        }
    }

    function fingerprint(uint256 a, uint256 b, uint256 c, uint256 domain, uint256[] memory beta)
        private
        pure
        returns (uint256)
    {
        return beta[0].mul(a).add(beta[1].mul(b)).add(beta[2].mul(c)).add(beta[15].mul(domain));
    }

    function virtualBus(uint256 kind, uint256[] memory f, uint256[] memory beta)
        private
        pure
        returns (uint256 numerator, uint256 fp)
    {
        if (kind == 2) {
            uint256[3] memory nu;
            unchecked {
                for (uint256 i; i < 3; ++i) {
                    uint256 flag = f[i == 2 ? 14 : 15];
                    uint256 nf = ONE.sub(f[11 + i]).sub(flag);
                    nu[i] = f[11 + i].mul(f[8 + i]).add(nf.mul(f[5 + i])).add(flag.mul(f[1].add(f[8 + i])));
                }
            }
            uint256 add = f[18].mulBase(2).sub(f[18].square());
            uint256 deref = f[18].mul(f[18].sub(ONE)).mulBase(1_065_353_217);
            numerator = ONE.sub(add).sub(f[16]).sub(deref).sub(f[17]);
            fp = fingerprint(nu[0], nu[1], nu[2], f[19], beta);
        } else if (kind == 3) {
            numerator = EF.sub(0, f[1].mul(f[3].add(f[4]).add(f[5])));
            uint256 domain =
                f[0].mulBase(4).add(f[3].mulBase(8)).add(f[4].mulBase(16)).add(f[5].mulBase(32)).add(f[2].mulBase(64));
            fp = fingerprint(f[6], f[7], f[13], domain, beta);
        } else {
            numerator = EF.sub(0, f[0]);
            uint256 domain = EF.fromBase(3)
                .add(f[9].mulBase(2))
                .add(f[4].mulBase(4))
                .add(f[5].mulBase(8))
                .add(f[5].mul(f[6]).mulBase(16));
            fp = fingerprint(f[8].sub(ONE.sub(f[5]).mulBase(4)), f[1], f[2], domain, beta);
        }
    }

    function fractions(uint256 kind, uint256 height, uint256[] memory point, uint256[] memory f, Challenges memory c)
        private
        pure
        returns (uint256[] memory nums, uint256[] memory dens)
    {
        uint256 count = kind < 2 ? 8 : (kind == 2 ? 5 : (kind == 3 ? 16 : 33));
        nums = new uint256[](count);
        dens = new uint256[](count);
        uint256[] memory betaEq = c.betaEq;
        uint256 gamma = c.gamma;
        uint256 b0 = betaEq[0];
        uint256 b1 = betaEq[1];
        if (kind < 2) {
            uint256 busAddress = integerMle(point);
            unchecked {
                uint256 mulB = kind == 0 ? b0 : betaEq[12];
                uint256 acc0 = kind == 0
                    ? gamma.sub(betaEq[15]).sub(mulB.mul(busAddress))
                    : gamma.sub(betaEq[15].mulBase(2)).sub(mulB.mul(busAddress));
                uint256 step = mulB.mulBase(uint256(1) << height);
                for (uint256 i; i < 8; ++i) {
                    nums[i] = EF.sub(0, f[2 * i + 1]);
                    uint256 v = f[2 * i];
                    dens[i] = acc0.sub(kind == 0 ? b1.mul(v) : v);
                    if (i < 7) acc0 = acc0.sub(step);
                }
            }
            return (nums, dens);
        }
        (uint256 numerator, uint256 vfp) = virtualBus(kind, f, betaEq);
        nums[0] = numerator;
        dens[0] = gamma.sub(vfp);
        uint256 gammaMinusB15 = gamma.sub(betaEq[15]);
        uint256 acc;
        unchecked {
            for (uint256 i = 1; i < count; ++i) {
                nums[i] = ONE;
                if (kind == 2 && i == 1) {
                    uint256 fp = betaEq[12].mul(f[0]).add(betaEq[15].mulBase(2));
                    for (uint256 k; k < 12; ++k) {
                        fp = fp.add(betaEq[k].mul(f[8 + k]));
                    }
                    dens[1] = gamma.sub(fp);
                } else {
                    uint256 value;
                    uint256 baseIdx;
                    if (kind == 2) {
                        baseIdx = i;
                        value = f[i + 3];
                    } else if (kind == 3) {
                        if ((i - 1) % 5 == 0) {
                            uint256 sectionIdx = (i - 1) / 5;
                            baseIdx = sectionIdx == 0 ? 6 : (sectionIdx == 1 ? 7 : 13);
                        }
                        value = f[13 + i];
                    } else {
                        if (i == 1) baseIdx = 7;
                        else if (i == 5) baseIdx = 8;
                        else if (i == 9) baseIdx = 1;
                        else if (i == 17) baseIdx = 2;
                        value = f[i <= 16 ? 9 + i : 77 + i];
                    }
                    acc = baseIdx != 0 ? gammaMinusB15.sub(b0.mul(f[baseIdx])) : acc.sub(b0);
                    dens[i] = acc.sub(b1.mul(value));
                }
            }
        }
    }

    function section(
        uint256 kind,
        uint256 height,
        uint256[] memory point,
        uint256[] memory values,
        Challenges memory c,
        uint256 alphaPower
    ) internal pure returns (uint256 constraint, uint256 balance, uint256 nextAlpha) {
        nextAlpha = alphaPower;
        if (kind >= 2) {
            uint256 count = kind == 2 ? 14 : (kind == 3 ? 35 : 96);
            uint256[] memory alphas = new uint256[](count);
            unchecked {
                for (uint256 i = 2; i < count; ++i) {
                    alphas[i] = nextAlpha;
                    nextAlpha = nextAlpha.mul(c.alpha);
                }
            }
            uint256 n = columns(kind - 2);
            uint256[] memory flat = Poly.slice(values, 0, n);
            uint256[] memory shift = Poly.slice(values, n + 5 * groups(kind), shifts(kind - 2));
            constraint = kind == 2
                ? Air.evalExecutionTrusted(flat, shift, alphas, c.betaEq)
                : (kind == 3
                        ? Air.evalExtensionTrusted(flat, shift, alphas, c.betaEq)
                        : Air.evalPoseidonTrusted(flat, shift, alphas, c.betaEq));
        }
        (uint256[] memory nums, uint256[] memory dens) = fractions(kind, height, point, values, c);
        unchecked {
            for (uint256 group; group < groups(kind); ++group) {
                uint256 jStart = group * 8;
                uint256 limit = jStart + 8;
                if (limit > nums.length) limit = nums.length;
                uint256 numerator = nums[jStart];
                uint256 denominator = dens[jStart];
                for (uint256 j = jStart + 1; j < limit; ++j) {
                    uint256 dj = dens[j];
                    uint256 nj = nums[j];
                    uint256 term = nj == ONE ? denominator : nj.mul(denominator);
                    numerator = numerator.mul(dj).add(term);
                    denominator = denominator.mul(dj);
                }
                uint256 inverse = helper(values, helperStart(kind) + group * 5);
                constraint = constraint.add(nextAlpha.mul(inverse.mul(denominator).sub(ONE)));
                nextAlpha = nextAlpha.mul(c.alpha);
                balance = balance.add(inverse.mul(numerator));
            }
        }
    }

    function evaluate(Layout memory l, Claims memory claims, Challenges memory c, uint256[] memory point)
        internal
        pure
        returns (uint256 total)
    {
        uint256 alphaPower = ONE;
        unchecked {
            for (uint256 i; i < 5; ++i) {
                uint256 kind = l.order[i];
                uint256 h = l.heights[kind];
                (uint256 constraint, uint256 balance, uint256 next) =
                    section(kind, h, claims.points[kind], claims.values[kind], c, alphaPower);
                alphaPower = next;
                uint256 padding = ONE;
                uint256 padLen = point.length - h;
                for (uint256 j; j < padLen; ++j) {
                    padding = padding.mul(point[j]);
                }
                uint256 equality = PackedPoly.eqPolynomialSuffix(c.equality, c.equality.length - h, claims.points[kind]);
                total = total.add(padding.mul(equality.mul(constraint).add(c.balance.mul(balance))));
            }
        }
    }
}
