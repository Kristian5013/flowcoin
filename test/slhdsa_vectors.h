// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for slhdsa_tests.c and slhdsa_parts_tests.c, written by
// slhdsa_vectors.py from the ACVP test vectors of NIST and a transcription of
// FIPS 205. Do not edit; run the script again.

#ifndef TEST_SLHDSA_VECTORS_H
#define TEST_SLHDSA_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// Byte strings are in hex. A signature is given by its SHAKE256 of 64 bytes.

// Key generation: a seed and its public key. The secret key is the seed
// followed by the second half of the public key.
struct slhdsa_keygen_vector {
    const char *seed;
    const char *pk;
};

static const struct slhdsa_keygen_vector slhdsa_keygen_vectors[] = {
    // NIST, tcId 91.
    {"ff5f8fb96649e664d83377719c089390af3372b8ce8fb1cdb5bc309ffa4c5b9c"
     "3efb56e7b995742825b3e54f49c262beea0e448d0acd9c583895a7d43f73d755"
     "0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52",
     "0251db115f174d2470af15cc57a75ed71f4a28a9d544cffee9dbf3ffe1788f52"
     "343f3c942f389822cb5db8c5fc21e4e7fb7b5becd5b1f1655c8db8755af5b4d6"},
    // NIST, tcId 92.
    {"6a2d33a6383469b29549837bf414eb96e9dc4951cf8ef0bd350650b08a71d627"
     "8a8fcd1b46d8db8ca348a091e8cf3ea2b5e8fd35b1ce222814649ce36cb93407"
     "5af81ec307df15ec67d9456367967f80b45f98b458cbff86f90570901dc824c2",
     "5af81ec307df15ec67d9456367967f80b45f98b458cbff86f90570901dc824c2"
     "bbfa709f797658ef460ff8b870011786a811fabed1e5946aa1d9ddf9f4a55d10"},
    // NIST, tcId 93.
    {"83ba0677915f79295e8569b3cbde45394350e2b557e3194f2273b2f6ae04677c"
     "49aae2527c84a6e212720889fc4f0db6d4d5281fff8ddb6e77d2a9ae3f4838fc"
     "8c245624085c35c6f3fabeb769da8ba4013e85dbd75d6672909411997c5a5f5e",
     "8c245624085c35c6f3fabeb769da8ba4013e85dbd75d6672909411997c5a5f5e"
     "e024fc5fea70c7ea37aab09d77d1cc60da4756975adac1a98be97e00dedd3bfe"},
    // NIST, tcId 94.
    {"3bb479f6e5fdbfebde2aa8d449c42bacc535d6875221931e8141d86aaad40bf5"
     "a58a5cdbabbef5e14d572dd49e7be52ba706f46a4368c4bb243e5793a9d1ed6e"
     "5f4893989ec88495416616fe10ba56b9f674e73f0f8da0ed54318b0599e3e5df",
     "5f4893989ec88495416616fe10ba56b9f674e73f0f8da0ed54318b0599e3e5df"
     "7fa98d331dbb564a14b04ba946d9be994d4851279779fc1964e465704cdda03d"},
    // NIST, tcId 95.
    {"7825bda3b4bb73fd55d2705ecb6468684f10d28929681060b5c9e2256427e253"
     "a2121426b267d110e34af1559ae4ed8c5d843d76d492a4eb65caf51ccde4402e"
     "d63f178e4abd00f63d238ad8b5285eeec0defddeb9e0fe9e723243ee49faf0eb",
     "d63f178e4abd00f63d238ad8b5285eeec0defddeb9e0fe9e723243ee49faf0eb"
     "7a0300fcbefd08b5a1590c64d38d3152790c20c3ffa8a02296ad69aad028f859"},
    // NIST, tcId 96.
    {"8d76b462b6201f946b4b188802ac01457655752e0a6bdadaeb5b4db4e765dac2"
     "2689a42c9453fa8ea97d0a06a537da98de80af3093b8b918f902b234c097ceab"
     "73cd6d5f3a32ed50a087d07c881d429ee43bb85fcee9b2ff924194de5f5edd63",
     "73cd6d5f3a32ed50a087d07c881d429ee43bb85fcee9b2ff924194de5f5edd63"
     "4699a7c1c039352f052100d57818abbba9247a2f33020e2764daf3b18b58acff"},
    // NIST, tcId 97.
    {"b804a94ad22940821362e6bfe40b22e067af1987292ff9995c96dbb34b4633b5"
     "ef11c3b172c832d0ce83b4a5e7edaf8114d74d71414baee833caa485e3c1e07b"
     "258258dc5312f25dc7121dbc9a51146934a1209b10fcd7573be2cb58a6ad77f5",
     "258258dc5312f25dc7121dbc9a51146934a1209b10fcd7573be2cb58a6ad77f5"
     "0b2e8a8714efc3de3e07d7bdd97c28648c41a232e15d558a00c25fc21dc5ef14"},
    // NIST, tcId 98.
    {"d089fb2e887125bd1ca972ca6e707662be0ec9dbf4799ed48160764f990c2a66"
     "d953d70429dbef81f461867ce3104fc5c8a583d3c2ff96b51f6e212c91864d81"
     "de1b45453c1091ecfb54a6eadec3a9803949e77233b8510741927c428d72a814",
     "de1b45453c1091ecfb54a6eadec3a9803949e77233b8510741927c428d72a814"
     "94e856777048bf0b3baa1451304f498f797655286db866caceb741252211e4c3"},
    // NIST, tcId 99.
    {"e183e115d7d20fb388aef19986eeb16ffd43fa4c7b15ecea5aba5616e6a4a5bb"
     "0945e28406331cf7cab65469378042bebc7af5ce7534ac0e78f38c8f069e48d4"
     "2bf4ec59720ed39280774c60d3181695bdba38bced7875bde26d3d5c03a63469",
     "2bf4ec59720ed39280774c60d3181695bdba38bced7875bde26d3d5c03a63469"
     "f9952c260f4facf56558fd17ee44a17998a80c3cd8ccb8a0ba43f2f8e1c6c7a8"},
    // NIST, tcId 100.
    {"ded926b88c6b187dff1f672ee668947adb257bc5a7c46df4bc7fe455c533c19f"
     "cd04f3793d4833a23784e8663e4ab700e921b41234e7e2ef2c8756ca51ac5b30"
     "fbb2490e96af75d747779bdb008c81f6c8ecea804cf73b0c2411d3ce6a76e693",
     "fbb2490e96af75d747779bdb008c81f6c8ecea804cf73b0c2411d3ce6a76e693"
     "6b0ccb98567234b40cec8006cdda7a988d1b6f446638f2976befc6f798dece44"},
};

// Signing. addrnd is empty for the deterministic variant.
struct slhdsa_sign_vector {
    const char *sk;
    const char *message;
    const char *context;
    const char *addrnd;
    const char *signature;
};

static const struct slhdsa_sign_vector slhdsa_sign_vectors[] = {
    // NIST, tcId 252.
    {"cf4e8b85e8c928e53aa372bdba1ee190f693f05815ffd5bd72e20b4b110f0ad8"
     "32ecfa42232bd46765e6fe939719d9a79eb03659f9a774181fc8c0abe408304c"
     "1edda595d67da3494e3cb771ab402a77afe0a9ca49a2fe18cf4aaee728c93087"
     "3df08068bd056b9c6fa1343b2bcf54cd82723cbda82718012edd43fd2aa48929",
     "87",
     "bc06f3155a65390150893fb890dbcfc2cbf2185b7520ab6321e2599b376322e7"
     "d9cc3a5437a51becc8e80969d140417edb070db7edc6edf65b2abb755101ea59"
     "f211f9d15aaac9d8aa05226217068ddd58aa9d21bc15f8d29e94fe017ec5f2ea"
     "4b206f5f1d99297828cacde5988c8a592b3a3b43ec35796270166b8322f2a377"
     "ebbaefa260b91793ee8957367769e9091821f3213ddea53ac2d019352c17017f"
     "00444e8196a27b1e5b782191703c32894c979a2471a3bc3a3c8545dbd8720b0f"
     "1ac872aaf235a1b24664c5fa18e2c008acf1a838261c4773ee41b73755c18321"
     "723a743144de7bf4d0c141b917ab7cf4bd9b9d5c947e4a8ef9b7886d297274",
     "",
     "d433243e4ee3280dada892f606da5096fd8d388b24461b8edd10f3cff700409f"
     "b3bb3999ae508cfb901ddae1967a9446babe1168c94ff48668ff705b9037d71e"},
    // NIST, tcId 566.
    {"8082c742fb4319f681f3840c472eb9eb42d488c77e9d265ee21dab7e15176882"
     "979f2268641e9574fdc902281ac11726041a07ee88b1af0e373b43e981711cd5"
     "ecced624530c7452d25767052bd43efeef926ad25c39f77da7585216aba91da3"
     "e80af00af4b54572bfd881316378573c9b05abaa3107aa6fc19a6aacd7b7aa4b",
     "0f",
     "54b272047909b7dd30b1ad83358db3435873cea071a6064dd9d69e4083711f7d"
     "09f697ba8e4b16870aa8889c9fa470f5510249e50825caeb6c00508f90c186b8"
     "4d4c28a6820445a259d7c63c92734d2a652f02092a6cc9319c1abed3ee6f5ed1"
     "e41a",
     "dad55c9589a5406ed085c009064bf3a2b86a37e19552ca9a56107fd8c68b1cd4",
     "c9d7ac77ba18428479ce632fc5b3227bbb540ddfba6440007c860f5c9f362e24"
     "0f144e409c130bb79f2b4fe08d4808d2f26f18e194a72ad1a0d56f591837dae8"},
    // NIST, tcId 570.
    {"3dc086d99757bb96144aac2711d6504ca64f1b5bb89b37a3c380ac42849c5253"
     "1ceae95487ed8808a7b3c486443dfef15275cc25d2638772f675e69a8e4177f5"
     "89a1eef9118699c431b77c49daa50546c9ee7848a09ee0db650cc0dae3c35d76"
     "f06083882359f25a6664011916e0b9bff034ce0a4c50c92aedc36c4ab00ac137",
     "a569d7f230789109c75b469d",
     "6d8593e56126cdc28c6372745c1010667c6af7f53772782262738d4651acd578"
     "f63bb10c121371e8758db4bf261c0102143fec6cfa3a401f91a5f9d30f434f41"
     "2399905e1325",
     "8e7c1267788f1f710581dea1fbac9707f17f55424704ba8e75ceed4097824405",
     "9593108a785d2c86e739d87355d51fbdd232230ee093b3b52af8fc872fd692ac"
     "e529a163d83b533ac94a13469b6f347abe2dba5ee74fea4e583cdec5b489a2d1"},
    // A message longer than a context can be, without a context.
    {"0db45b02a950f79e45ec933ae1882fd67d24cb7219c0670eb55c03aa51f89f46"
     "ed943be28930d77e25cc731ac1680fb65d04ab52f9a047ee953ce38a31d87f26"
     "cd741bc26910b75e05ac53faa148ef963de48b32d98027ce751cc36a11b85f06"
     "a9b019bbc704d2c794eae38afaa01af3db3f5763d414fd33a740fce899eec5b3",
     "39e0872ed57c23ca7118bf660db45b02a950f79e45ec933ae1882fd67d24cb72"
     "19c0670eb55c03aa51f89f46ed943be28930d77e25cc731ac1680fb65d04ab52"
     "f9a047ee953ce38a31d87f26cd741bc26910b75e05ac53faa148ef963de48b32"
     "d98027ce751cc36a11b85f06ad54fba249f0973ee58c33da8128cf761dc46b12"
     "b96007ae55fca34af1983fe68d34db8229d0771ec56c13ba6108af56fda44bf2"
     "9940e78e35dc832ad1781fc66d14bb6209b057fea54cf39a41e88f36dd842bd2"
     "7920c76e15bc630ab158ffa64df49b42e99037de852cd37a21c86f16bd640bb2"
     "5900a74ef59c43ea9138df862dd47b22c97017be650cb35a01a84ff69d44eb92"
     "39e0872ed57c23ca7118bf660db45b02a950f79e45ec933ae1882fd67d24cb72"
     "19c0670eb55c03aa51f89f46",
     "",
     "",
     "59c80c6425bb191f6da39c657bdc4d3585432765eb0612dccaa371f700797727"
     "9fd3ac3e57b4cd2fdfc73fb1d423940cfd1a2f0ff87e9ddedf12829a391fa793"},
    // No message and no context, hedged.
    {"ad54fba249f0973ee58c33da8128cf761dc46b12b96007ae55fca34af1983fe6"
     "8d34db8229d0771ec56c13ba6108af56fda44bf29940e78e35dc832ad1781fc6"
     "6d14bb6209b057fea54cf39a41e88f36dd842bd27920c76e15bc630ab158ffa6"
     "10cebb06f92d8da4cb50cb8035287fa4293f27f2b147299f83897bad869b20d6",
     "",
     "",
     "29d0771ec56c13ba6108af56fda44bf29940e78e35dc832ad1781fc66d14bb62",
     "830c4d5bc2a3a76eff2b25c31e943ec7869fdb69affc023f232a09ad08d0f475"
     "1c5e90e4b94f9532c32935bb39fbd193b65ade21593c45a5b68b7c54febb4057"},
};

// The seeds of the cases below, which test the parts of the scheme one by one,
// and the public key of the top tree that they give.
static const char slhdsa_parts_sk_seed[] =
    "650cb35a01a84ff69d44eb9239e0872ed57c23ca7118bf660db45b02a950f79e";

static const char slhdsa_parts_pk_seed[] =
    "a148ef963de48b32d98027ce751cc36a11b85f06ad54fba249f0973ee58c33da";

static const char slhdsa_parts_root[] =
    "0b410c25123e30eb37747c9a49deac24474d8750a95c4646a5b860e1301d92fd";

// WOTS+, for one key pair of one tree. For each message: its signature, and
// the public key that the message leads to from a signature made of the bytes
// 167 * i + 13 modulo 256.
enum {
    SLHDSA_WOTS_LAYER = 5,
    SLHDSA_WOTS_KEY_PAIR = 200,
    SLHDSA_WOTS_LEAVES = 16,
};

static const uint64_t slhdsa_wots_tree = 0x0123456789abcd;

struct slhdsa_wots_vector {
    const char *message;
    const char *signature;
    const char *pk;
};

static const struct slhdsa_wots_vector slhdsa_wots_vectors[] = {
    {"0000000000000000000000000000000000000000000000000000000000000000",
     "abeaa7ed9db64840dd7116b08cdd6bebc783755ae6eac15d85afecc812d170df"
     "399a928ce33e205ea804e96582039b03161709da2da04f1b5b6c2fa5fd38f08f",
     "a12087946ba321af72ec40fce72480df97e7340e297fd79ac6ff139ba2e9fcad"},
    {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
     "787cdd9a52dd469e4f59686ec890190aa919b4ee1dc73040917875d6142a7e41"
     "d51320c74bee8dba911a7f4e4bef4a3653177e030e3dc8b275b75720dd6936bc",
     "47f3f775a5fcdd4ca2aa3b565b74cd691a334e1d3b5d3970495383fdbfbc2063"},
    {"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f",
     "1d19676ee4a8763a7c113736fdc5cc2bb205da7324225ce1e1f02d96d675b97c"
     "79005fe4214baa853900da0d0a0101f32c3a3d509243db845de7c74035fcad27",
     "98506647b2caba6c082277245ae4be01c12bee832a30601ea5648430c02cb02f"},
    {"f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0",
     "d47655aebc323a737bfd7597c5f0d216411d7b3974fdd74603fec7fc9821af3a"
     "cbaa9698c91d84e2d9ae0ada3f471f8a2eb96d081807c76b7a96c267f905811e",
     "96e5d4e646badfbf99720482980e83fe9adc0c892c621de2a61b3f3e920159ce"},
    {"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
     "16477841db2480d9e83aca6eaf00c171fc678a549cc4f84118e651990d508476"
     "d20b18460acb2a0b5fc74b8c67942cd55b986afe650c8d492c6e098523911c4d",
     "86a0d5f416198a06c2c18c355e78eabbeb44690989daeacd027032107b9f60f6"},
    {"15bc630ab158ffa64df49b42e99037de852cd37a21c86f16bd640bb25900a74e",
     "142cce93dc515d0b2202c42c03066cf26b09a2930e9118c3e63cc5b430612464"
     "1cd77345e24f7525f34bce66e0b42f28983fbc927b7ce8d7aa4123813b16722b",
     "54e32fac06ce3c944fa0657cd20d0c72434b785dee19c2f3e3fd7d2f948da42e"},
};

// The public keys of the key pairs SLHDSA_WOTS_LEAVES to SLHDSA_WOTS_LEAVES + 7 of
// that tree, and of key pair SLHDSA_WOTS_KEY_PAIR.
static const char *const slhdsa_wots_leaves[] = {
    "e9541f5157465a617fbc91e621133b9c2345e655bf7f0d47231e724b94ac6113",
    "8fadd337dfda7405ae83be3b60159b8b9f42d59f03a5dae15a642bc629a736a5",
    "c77f8cdfa06e2cc09b1580c551d9136629cbfa14ebb5e17e6d500737b43c0fae",
    "f8b925b09f9eaaef62d04f825a9cae98171a95eb29b0c208b778bc84b31d79e0",
    "97bb9a5c6c37fe1afabedc5fb5e41b67eaeaa9aee68bd2436d7409110f96d9f0",
    "4ac868a033935c99c7dd4f34a64310a17f78ee8258e4f2331743e848529bc122",
    "8bbd692d209b95a8c8f7a7725c9c63c9113ec144b05fa186828a4b42527216f4",
    "9230ede744d82da03358e12a8afa2098588b0f4cedffecb269d2a23945c5508f",
};

static const char slhdsa_wots_pk[] =
    "2d8abe3c425094700f05161346d4c20556a6608d53f3071fa4726f7442d9d16d";

// XMSS: the signature of a message by one key of one tree, and the public key
// of the tree.
struct slhdsa_xmss_vector {
    unsigned layer;
    uint64_t tree;
    unsigned leaf;
    const char *message;
    const char *signature;
    const char *root;
};

static const struct slhdsa_xmss_vector slhdsa_xmss_vectors[] = {
    {0, 0x00000000000000, 0,
     "0000000000000000000000000000000000000000000000000000000000000000",
     "94af0230a465156c1f8f7ffa013f1fbc8b74df2c4438fe9caa08e26689b5d172"
     "250c89aa3d007e7fe02199b9ecc219691723e71f63e2ca06d48fa42b780bd8fa",
     "2eb3f63a6638140e878a82bfac9edeaa55bce5397929fd7c46f467b5f160f183"},
    {7, 0x00000000000000, 255,
     "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
     "caaf534a6e375a49c92eee587a2ce270df7dc83d2b9f6999e4bc949cb29a41d1"
     "f7535342564f82750f222b638a40ab371103bbb40e0a5d7c78c6a50bcf2aa1d6",
     "0b410c25123e30eb37747c9a49deac24474d8750a95c4646a5b860e1301d92fd"},
    {0, 0xffffffffffffff, 100,
     "51f89f46ed943be28930d77e25cc731ac1680fb65d04ab52f9a047ee953ce38a",
     "91f690b9f037929a705d75a8ad2fcfcac8ad0682d807d8a546351b9b03ff519d"
     "e3be8508d91c959ffdccd7b2046b28c9eb39b8dbaad4942ebb5af1a3c799a141",
     "4f132f86b2abbde8ef350527aa2de18b86a85b58ecf64a9b02263266df036c8d"},
};

// A message digest, what it splits into, and what a signature is made of from
// there: the FORS signature, the FORS public key, and the signature of that key
// by the hypertree, which leads to the public key above.
struct slhdsa_digest_vector {
    const char *digest;
    uint16_t indices[22];
    uint64_t tree;
    unsigned leaf;
    const char *fors;
    const char *pk;
    const char *hypertree;
};

static const struct slhdsa_digest_vector slhdsa_digest_vectors[] = {
    {"0000000000000000000000000000000000000000000000000000000000000000"
     "000000000000000000000000000000",
     {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
     0x00000000000000, 0,
     "f8895afdd26ea40de3bd79a041d5043b22e6df1bd7b0d5f5864b7aeea4f93c23"
     "6c166820d170d6ba527c254962756350cd8e811daa5f1569aa9abd537dc3d4cd",
     "7c245b691d19f0916c88d43349c4ecaf6b5ecfe4e439e3f4412afdc886ef9fc3",
     "28c9fb51ad85e6a90a724b5976c2054f8ca4413924ec474e676baa276dd2075d"
     "d11d691a75af75288a91ed9b9a478ca726af3ff0c6a0c07a741afc4d6e7940fa"},
    {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
     "ffffffffffffffffffffffffffffff",
     {16383, 16383, 16383, 16383, 16383, 16383, 16383, 16383, 16383, 16383, 16383,
      16383, 16383, 16383, 16383, 16383, 16383, 16383, 16383, 16383, 16383, 16383},
     0xffffffffffffff, 255,
     "949a45026ce2cba991370c980b890818e916a8f7456dfde5b65f3de4200b73ba"
     "6c0ed1387c046bb2dfcf3939fc6b0149308c2b24e64582f1d324b6fd61d9e4c8",
     "cebcd2139c07d6d31e3a261e6b9e4c111360315f59ab7bd44507c8fb3c4c33c1",
     "a0ece4ec1d479a97af26c18930ea258cbe9a1a83dbb07dccc9b4691a3f93bf8f"
     "e93a134a3dfab846864e1e3e30193a94eae2104e22bcb88cf0a43d786290cc6a"},
    {"0000001001c00803fc10004041ff0800fff4001fff8002001c0e7efffc03f01f"
     "fe3ffefffc00900123456789abcd80",
     {0, 1, 7, 8, 255, 256, 257, 511, 512, 4095, 4096,
      8191, 8192, 8193, 12345, 16127, 16128, 16129, 16376, 16382, 16383, 9},
     0x0123456789abcd, 128,
     "520dd5f3c2a79913d2e1952b1e67b851df3284572827e184ce75b42ffa72ffe6"
     "57c7c1a8de10a14dc56d64366cf11a8274095d35a243b44ad3db656dc33409e9",
     "bc7c88d1d6520fa2565c8edeb79557b9747c3f61a9f4d2217b0cf8446aff0768",
     "6a5074881dbdfd65c6b356d6ce198b92653f0056dd273bae2837e8318926e9c6"
     "7d1c14e315f1d4fb056eac90d0868fe65b8e8fa6608e3283d446fcbf4a5dedf8"},
};

#endif
