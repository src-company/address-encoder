import { describe, expect, test } from 'bun:test'
import { bytesToHex, hexToBytes } from '@noble/hashes/utils'
import { decodeTacAddress, encodeTacAddress } from './tac.js'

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

// real vectors generated with z0r0z/tacit's compiled wallet (tacit_wallet_v2.wasm),
// seed 0x07…07 — matching contracts/starfish/wallet/src/tests.rs fixed vectors
// version 0x01 (alpha: chainId 1, ALPHA_LANDER) whole address
const starfishWholeV1 = hexToBytes(
  '01194867931f917c48650abf5d163aa3a32bbf25c35d4e416d34f114d35c1202aa0349aeef329bbc7c14fdc0196e7bd03e5cc7091ad57e667b7e551a41e033e0f7e0b566230f70993c35b726648b09673f698a2aea5cafe5b0bfd9b1920b2c744dda9d3e456db2accddbd0c8cb6031b8324bf3c00a475c2b3dca4467a8b778727742a5a650f0ac5c582e0b09b616d74394c275ca735359d5273e85a264a50af13325df50cad28712b6312d7ec477c59b7f6ef8174a50734e0343643b05ef04c2b9d1a5a2c5330ada715202a36b7bc04262191fda613d66c584f57c41249c8ac82c1e8c81cc856c2706538b5b38fcf074f5820544c948566a87c121991e8b70b031ad3224a764d532264a09e84acc1717adb399a45591648e7777ffa255a1a14b9fbcc4e0b220f592383dfb70dee9a31917a86d001f79c24bff8011449c964a1c67f48320c422afbaa07de82acedf825715b6347d564a360538288164c7d00e50ba0f15994d81e0294dd1b0d4091bb7f283871270c0d4258fb58a00011990872270f851c3d79cdb46c978898465d73f68b6583572ccacd90faf0b2280d76278d209ea54a1885687f315588c2728535885616c8ec79aa24ef87e505485c67ace224a1ca6e714430417dfea666fc9904b061f580a3296b3bb4ed3ae31ccc17d9123e7ac1f969576a7e27f122687ddfaca08b39419c29af3fca4ff720fc649500fb3046f311d02e200e6750e3f773c9ab75ef3c5cbd3e5bd0206c6391b66818330e85a792e6b829e6671631c61fe481ff50b846fc7a329412340a8902974acfa9abaf726337a8b56b974c95280674942015fca5115a98ef7e322539a14f8d6706bb133fec3a1c5d0162a4391faaca81c5bcd81d6baed4cc05f737ba6e526c571c779160980877d8bda6e9e7aa7b4999ed27445655100fd4715295a6eb248435af3c5ca1201022c39fdb50bbc43b00f1bcf079b7d07344b778cb205db87d506a0339527c3902dce0a43e34a94df62b08952a787f0890cd35fa107a8cdd20f6938196b88c482fb624f830e9558c0366557da0168308968da50a1d574a3434692c5ec914d8b00270215d743ac30d509f54c8f5ea52c801b34ace49d09720cf646b536ecaacd1701b5fca01e703a23404c38b99b94f8c1ed5111f8b2194413403bf170c1d4688e8504880857c96b339e9aaaa897c4b65c945145508b66422a015550557a2e1b3b0775b1064a944705971fca2009f72f36844407182956fabea5b2231f94316df8b3134059f1f4673b68b0496c98facaaec1484b1e3a0e1d697a35484d411c18d170a4d9373f10a1af9c08768aeb58cb0926e62c52f08bb576b6216565b67f614f5be5847ad6571dfc5be26c2c47931a1a8c48f71c85e3f61d1e762cc0339d99ba0744d236462a70e6ab2e123b485686b1969318960c4c84fc50ba3563d904bfff7428e7e84da46449b76aaf28b288db23415de332c9c55bfc073f74dccb773a3f2f7b7eb1f11e4d743698147908819815540c2e045970db8034098a66d11338f18a78c21e14a8261aa0054d0c20dfa77b72d2424aa50e59c421338807a16258c8f24c25095edee79e37d171ba13c22cab7fef6444d808b5f86b8d00885d32157bfa9a69d7d14284d2634327bb0794bec93b04a68937e167200e037e8f1cc24af4bf6e151891400e8142544c4900c40b01293998ba8294c0d175e308b798413dfc26e6a80bc59e5bce010d6e5897ae46ce34c5f7425a8f8eea7f8e126b97037e55da7818',
)
// version 0x02 (deployment-bound: chainId 1, lander 0x11…11) whole address;
// its checksum binds the deployment so it is not locally verifiable
const starfishWholeV2 = hexToBytes(
  '0258ff9c271164f78d37b456671f5cc95719132a3149d5b8032c45a03310efa2b4026434b6b2e951507d6536728787d3997fc8347067d2f7c76803accec6563aefb968291a44e602746867aa4050b17c8d1c349fe8b85fb2e7898fa964a821cf83f0270d91203d727857cb36d148154f7b27763b0781c1a200410560463b83688f3eb07401a313f8f327c4d532f0981fbcbb6e8dac1f9fa440d083c8b782410ce56b22fbc07cba727734ccd7147f317b6763bc368bf29a7e3686c960ab22eca887db59ad3186d6132ca6b414d808473524b0ec638f92d4cad0c62fc97b4c43d327b042298495b430872e90e5440c00c9e17142a735be175c851cfaac80792ffa700a62688474941877a597b2090f118b8e8f1cca2dc371db44a9535b46e363c6cc91a55175983cdb8add9aca7621171f6681f4c8c7b303c1c73c36f3e30b524148b226b02b9ab48c6a7048e65fcdcc7b1998c841568ec353475083923ba65270161c9b41c7fd77463f114d43576c654b43ddf363e18567b7d6612d4c1d66d94dbb96164e818f04084c9fcc2977551c1b5aa4e5e007028742bb784d71a961862867f797bffad60fcde3cda4866867132aca7a79d84b877c475def972f9d9baeaab8534126c6f277c16e2668b879b07bc167f9e8c592c882e465b7a01719a07b3ca7b87421597fd845569c89be6b619e1f93ae38ea9c038b1199da74875a348e31bfe7bc73272866b9ab28c3a77b8036616c8a72d4b45ab8d49a4676899e567c8da5112884385b511e0613c30a9b3a217ca36fe4611d0866aaa41b841c19d8f69c22969c0f527aa669651078a48e7a117827a1722a0546e63f8f5a994e1225ed75037277c9e9e62effb629c8f77af3d366f8a464d477c13b1a64365a89742a0801e25cdaa780b96514fbb165ca233fd5e6c6de8a6284e6084423c2f0339080b6003d3415bfa84dbed36a18832800f33c99a962d2f07c0d06a5844cb692f4163ee71687b71ba6f59669cc6dcaa69c98256398b51ab9a3c7c67bbbc5b56ee92b2a5f668fb42a45b8c9187653b2b2db89b2e51d037c0aef8a0bac42bccd642029ca0251d8228bc78eaff3303714c0ea7345453cb5c12087f25087405954437b805c436e80eaaf4536953cecbf87206298a79e5e13704b3a45175a13afc657603a5365f92ec8ea755a408eaa2185c7d9cce0f277ebb31a98a477993ac94b8411589616383ac4db592ed1a1a976171cb70384dbd23cb04754ea05341216ac3ad9b481775398a069ef68bd9d98cd360b6f13260d9e8587a3c02a7d64a95d1c8d6103a62bf8bfdadab8efc34b3f615b81b91a7162a6b0482c5d6cc3df7070b0038028030993c0a2fb3785b7f51dfdc07fd5879f568a0d541a025c20c8f3f86533cc69d330021968bf87850d1874a796489a979934a2267707913d54f33863370ee4e1432f019bcf049de0f30f3e5b7d32c24e8c72c6b4e781cb49a35b144cf2274d596acffcbb9dd1d44a95125df700499b5bce22d89b87532568fa65c933377acba6c98b47a9f1762318a1c6a148222c82ffe5ad9c3c6bbbfca439e87465488c2a4a1ee7bb969098883e5693eebaceec47ba622bb4f19a57fda7407ea4854882b638c2a26a534b3ee54ee7bc8bf2118dc58bc4b30499798c34e7f96db6a3205b4bc3bbec83a4035fa5a0836490aa4f1724f52b84fbd67012dc7118f98ead72968204a0a981a552799089b343224108394132159faeb1c4287c2c9e168609266a58e867641327d058ca7a',
)
// short address (32-byte fingerprint of the alpha whole address)
const starfishShort = hexToBytes(
  '603e6363623c602a9e82c9890ce4b162799a873fab2269c97caae4195971ad31',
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
