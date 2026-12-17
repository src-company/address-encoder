import { sha256 } from '@noble/hashes/sha256'
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  utf8ToBytes,
} from '@noble/hashes/utils'
import type { CheckedCoin } from '../types.js'
import { createBech32mDecoder, createBech32mEncoder } from '../utils/bech32.js'

const name = 'tac'
const coinType = 74617

const hrp = 'tacit'
const limit = 512

const starfishPrefix = 'tacit2:'
const starfishShortBytes = 32
const starfishWholeBytes = 1254
const starfishAlphaDomain = utf8ToBytes('tacit-v2-address')

const tacitBech32mEncode = createBech32mEncoder(hrp, limit)
const tacitBech32mDecode = createBech32mDecoder(hrp, limit)

const verifyStarfishAlphaChecksum = (bytes: Uint8Array): void => {
  const checksum = sha256(
    concatBytes(starfishAlphaDomain, bytes.subarray(0, 1250)),
  ).subarray(0, 4)
  const expected = bytes.subarray(1250, 1254)
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expected[i]) {
      throw new Error('Invalid tacit2 checksum')
    }
  }
}

export const encodeTacAddress = (source: Uint8Array): string => {
  if (source.length === starfishShortBytes) {
    return `${starfishPrefix}${bytesToHex(source)}`
  }
  if (
    source.length === starfishWholeBytes &&
    (source[0] === 0x01 || source[0] === 0x02)
  ) {
    if (source[0] === 0x01) verifyStarfishAlphaChecksum(source)
    return `${starfishPrefix}${bytesToHex(source)}`
  }
  return tacitBech32mEncode(source)
}
export const decodeTacAddress = (source: string): Uint8Array => {
  if (source.toLowerCase().startsWith(starfishPrefix)) {
    const hex = source.slice(starfishPrefix.length)
    if (
      !/^[0-9a-f]+$/i.test(hex) ||
      (hex.length !== starfishShortBytes * 2 &&
        hex.length !== starfishWholeBytes * 2)
    ) {
      throw new Error('Unrecognised address format')
    }
    const bytes = hexToBytes(hex.toLowerCase())
    if (bytes.length === starfishWholeBytes) {
      if (bytes[0] !== 0x01 && bytes[0] !== 0x02) {
        throw new Error('Unsupported tacit2 version')
      }
      if (bytes[0] === 0x01) verifyStarfishAlphaChecksum(bytes)
    }
    return bytes
  }
  return tacitBech32mDecode(source)
}

export const tac = {
  name,
  coinType,
  encode: encodeTacAddress,
  decode: decodeTacAddress,
} as const satisfies CheckedCoin
