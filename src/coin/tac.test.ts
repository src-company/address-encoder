import { describe, expect, test } from 'bun:test'
import { sha256 } from '@noble/hashes/sha256'
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from '@noble/hashes/utils'
import { decodeTacAddress, encodeTacAddress } from './tac.js'

const makeStarfishWhole = (version: 1 | 2): Uint8Array => {
  const body = new Uint8Array(1250)
  body[0] = version
  body[33] = 0x02
  const checksum = sha256(
    concatBytes(utf8ToBytes('tacit-v2-address'), body),
  ).subarray(0, 4)
  return concatBytes(body, checksum)
}

describe.each([
  {
    text: 'tacit1qqpsxr8grjvk4asyvlk4aguyd0suvtmg3cevxxcznec82u70rrxps7hjqgedd68hq0su4dzzvcsl482xhz8put8p5fv7qctmg7k9twznf6lngqcvaqwfj6hkq3n76h4rs347r330dz8r9scmq208qatneuvvcxr67gpe2s29',
    hex: '0003030ce81c996af60467ed5ea3846be1c62f688e32c31b029e707573cf18cc187af20232d6e8f703e1cab4426621fa9d46b88e1e2ce1a259e0617b47ac55b8534ebf34030ce81c996af60467ed5ea3846be1c62f688e32c31b029e707573cf18cc187af2',
  },
  {
    text: 'tacit1qqps9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczlduk6e0c7',
    hex: '000302989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f036d4fcf6cd1084f448d7ef18ef159dd27ad129d784978993cb89db49d112db0b302989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f',
  },
  {
    text: 'tacit1qzzs9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxqngxmx5kxhvt2xqfmf4rufjqgcrgplldjykhww6nnq83gv2kcplcplm0hgggeadk2kqtqtqrk6qpedvat59c6sdeam6ankwjfjgldpjp05v82lv45dajuwype9n88tfdv4d0ta6qyvd9zzzwq58ed9pq75emyyf75',
    hex: '008502989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f036d4fcf6cd1084f448d7ef18ef159dd27ad129d784978993cb89db49d112db0b3026836cd4b1aec5a8c04ed351f13202303407ff6c896bb9da9cc078a18ab603fc07fb7dd08467adb2ac0581601db400e5aceae85c6a0dcf77aecece92648fb4320be8c3abecad1bd971c40e4b339d696b2ad7afba0118d2884270287cb4a107a99',
  },
  {
    text: 'tacit1qqrs9xyupdmvk43ew87un0hnrmqxcdtq7vjf6mhfuhvrc4mz2ktwqhm0qdk5lnmv6yyy73yd0mccau2em5n66y5a0pyh3xfuhzwmf8g39kctxq5cns9hdj6k89clmjd77v0vqmp4vrejf8twa8jas0zhvf2edczldupxsdkdfvdwck5vqnkn28cnyq3sxsrl7myfdwua48xq0zsc4dsrlsrlklwss3n6mv4vqkqkq8d5qrj6e6hgt34qmnmh4m8vayny376ryzlgcw47etgmm9cugrjtxwwkj6e267hm5qgc62yyyupg0j62zpafjgjz2hf',
    hex: '000702989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f036d4fcf6cd1084f448d7ef18ef159dd27ad129d784978993cb89db49d112db0b302989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f026836cd4b1aec5a8c04ed351f13202303407ff6c896bb9da9cc078a18ab603fc07fb7dd08467adb2ac0581601db400e5aceae85c6a0dcf77aecece92648fb4320be8c3abecad1bd971c40e4b339d696b2ad7afba0118d2884270287cb4a107a99',
  },
])('tac address', ({ text, hex }) => {
  test(`encode: ${text}`, () => {
    expect(encodeTacAddress(hexToBytes(hex))).toEqual(text)
  })
  test(`decode: ${text}`, () => {
    expect(decodeTacAddress(text)).toEqual(hexToBytes(hex))
  })
})

const starfishWholeV1 = makeStarfishWhole(1)
const starfishWholeV2 = makeStarfishWhole(2)
const starfishShort = sha256(
  concatBytes(utf8ToBytes('tacit-v2-address-id'), starfishWholeV1),
)

describe.each([
  {
    label: 'short (32B)',
    bytes: starfishShort,
    text: `tacit2:${bytesToHex(starfishShort)}`,
  },
  {
    label: 'whole v1 (1254B)',
    bytes: starfishWholeV1,
    text: `tacit2:${bytesToHex(starfishWholeV1)}`,
  },
  {
    label: 'whole v2 (1254B)',
    bytes: starfishWholeV2,
    text: `tacit2:${bytesToHex(starfishWholeV2)}`,
  },
])('tac starfish address: $label', ({ bytes, text }) => {
  test('encode', () => {
    expect(encodeTacAddress(bytes)).toEqual(text)
  })
  test('decode', () => {
    expect(decodeTacAddress(text)).toEqual(bytes)
  })
})

test('tac starfish address: decode uppercase', () => {
  expect(
    decodeTacAddress(`TACIT2:${bytesToHex(starfishShort).toUpperCase()}`),
  ).toEqual(starfishShort)
})

describe.each([
  {
    reason: 'invalid hrp',
    text: 'xch1f0ryxk6qn096hefcwrdwpuph2hm24w69jnzezhkfswk0z2jar7aq5zzpfj',
    error: 'Unexpected human-readable part in bech32 encoded address',
  },
  {
    reason: 'bad tacit1 checksum',
    text: 'tacit1qqpsxr8grjvk4asyvlk4aguyd0suvtmg3cevxxcznec82u70rrxps7hjqgedd68hq0su4dzzvcsl482xhz8put8p5fv7qctmg7k9twznf6lngqcvaqwfj6hkq3n76h4rs347r330dz8r9scmq208qatneuvvcxr67gpe2s2q',
  },
  {
    reason: 'invalid tacit2 length',
    text: 'tacit2:abcd',
    error: 'Unrecognised address format',
  },
  {
    reason: 'tacit2 non-hex characters',
    text: `tacit2:${'ab'.repeat(31)}zz`,
    error: 'Unrecognised address format',
  },
  {
    reason: 'bad tacit2 v1 checksum',
    text: `tacit2:${bytesToHex(starfishWholeV1).slice(0, -1)}${bytesToHex(starfishWholeV1).endsWith('0') ? '1' : '0'}`,
    error: 'Invalid tacit2 checksum',
  },
  {
    reason: 'unsupported tacit2 version',
    text: `tacit2:03${bytesToHex(starfishWholeV1).slice(2)}`,
    error: 'Unsupported tacit2 version',
  },
])('tac address invalid', ({ reason, text, error }) => {
  test(`decode: ${reason}`, () => {
    expect(() => decodeTacAddress(text)).toThrow(error)
  })
})
