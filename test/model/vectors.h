// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for the tests of the model, written by vectors.py: do not
// edit. The model there follows the words of model.h with the models of
// nvfp4 and of float32.

#ifndef TEST_MODEL_VECTORS_H
#define TEST_MODEL_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// A model and its tokens are drawn from SHAKE256. The floats of a term of
// a matrix are the stream over "FlowCoin model test floats" and four
// bytes: the number of the case, the kind of the matrix as model.h counts
// it, the number of the block, which is zero for the two matrices outside
// the blocks, and the term. Two bytes give a float, the lowest first: the
// number that they are less 32768, times 2^(power - 15), where the power
// of a first term is by its kind 0 for the embedding, -3 for the read and
// the second matrix and -2 for the others, and that of a second term is 4
// less. The embedding is quantized by nvfp4_quantize() and every other
// matrix by nvfp4_quantize_transposable(). The tokens are the stream over
// "FlowCoin model test tokens" and the number of the case, two bytes for
// each, the lowest first, as a number modulo the tokens of the model.
//
// A kind has two terms where its bit of `two` is set. `vectors` and
// `shares` are SHAKE256 of what model_forward() writes, four bytes for
// each float with the lowest first, 32 bytes of it in hexadecimal.
//
// With `gradients` the model is not drawn term by term. Its weights are
// the floats that are drawn for the first term of each matrix, and
// model_set() makes the model of them. The targets are drawn as the
// tokens are, over "FlowCoin model test targets", and the key is 32 bytes
// of the stream over "FlowCoin model test key" and the number of the
// case. `gradients` is SHAKE256 of what model_back() writes: the gradient
// of the embedding, of the output matrix, and of the six matrices of each
// block in the order of model.h.
struct model_case {
    uint8_t number;
    size_t tokens;
    size_t width;
    size_t hidden;
    size_t blocks;
    size_t sequences;
    size_t context;
    uint32_t two;
    const char *vectors;
    const char *shares;
    const char *gradients;
};

static const struct model_case model_cases[] = {
    {1, 64, 64, 64, 1, 1, 64, 0x00000,
     "aadae0fcd8363b8f66751f03320922aa5ad14afe0aee0916810880bce153729f",
     "270d794c4f97a7df784661362a509c7c633a05d43fb87e280de0fbabff68e195", nullptr},
    {2, 192, 128, 256, 2, 2, 64, 0x00000,
     "911e605057ae02ac73719d6eed98f9f1d6bab77062372b43fb5314d64dab146b",
     "071583bb9dedfddddb426e87627e54e402cf19f11e7d921c3912f1449c21ecd7", nullptr},
    {3, 128, 64, 192, 1, 1, 128, 0x00000,
     "d3033cd8a74c4b61097adaaa1041fd2788124df7ce10c89461570a92bfd99836",
     "c7903ffaeb8f2eeafc2743fbba4530b2d4a420d65b3e471e494de5ceda43f7a2", nullptr},
    {4, 64, 64, 128, 2, 1, 64, 0x1ffff,
     "2fcbd181f21b5a1ae41ca5b9e7d25e2cfc2a5138fd85ef31c07e9c2e819691af",
     "92b6da944c1e0106262ad13e29f8f7280558484d9da6da004690037ceb9f48fd", nullptr},
    {5, 128, 128, 64, 1, 2, 64, 0x1ffff,
     "78c3221f88662d0704e0b48b6c8b6e562b14cf542adeaf47c63f2235b585756e",
     "89cc2e0628387a25d998a84b8d8787356a15f6997c83b967f54e061d009bf48d", nullptr},
    {6, 64, 64, 64, 1, 1, 64, 0x0aaaa,
     "0f771531d49d7a0f8b0ad99b22cd17f08532ab5974b8d7c64370918b54f3c370",
     "6b956b7b4b41f2b9060280821ab29b1a25d61bbd03475570ee0f6e7f9fda5999", nullptr},
    {7, 64, 64, 64, 1, 1, 64, 0x15555,
     "5d148cc63cbbfc2886d63901eddf3e10c3c970e7b8f67b85e9438d0538256677",
     "7bdafe398038cd74882a41a7e819e98f533370999ae8691c0950ae4d8f0655ba", nullptr},
    {8, 64, 64, 64, 1, 1, 64, 0x0cccc,
     "4252064a6bde4433377ae93210fb1aad974e936a367b73829d0642816cb6e8d3",
     "9bdd5534d3bbf6c1f27f379fbc697237a64b902cdcf7399acf4b661c21149356", nullptr},
    {9, 64, 64, 64, 1, 1, 64, 0x13333,
     "83bc5b71c4ab603d07d5e14912ed13e9c48db094e1d359b245ee28b8cf32cb14",
     "84e8c49d749f53efa895b094a39b438ebc772a9594cbd369575a11a85d02c289", nullptr},
    {10, 64, 64, 64, 1, 1, 64, 0x0f0f0,
     "879f5959829ce8762c8356a508bffd9e55b9a2a0643e63ac11994c46fbf29298",
     "4d09a6ebe9b80c5c79be5a80ea6f34484f9cd17ae4b7ab31a19af2fb8160c403", nullptr},
    {11, 64, 64, 64, 1, 1, 64, 0x10f0f,
     "dae9a79f27c392a896b1a926fb75b6a9772111899834b87a40637e838cc4cf0e",
     "d277c28f7ff73cf0a0a29093a84f615611e42fb7cb931476d3a08cf8f6d9826c", nullptr},
    {12, 64, 64, 64, 1, 1, 64, 0x0ff00,
     "da4405a190eb3b0a9de17b92477757c1c709dd526c4a406c639da82dff93b9fc",
     "91cdfca94d1e5587a68f6f38601fa18b8d66f6edcf6c81fc1d31ca90c1ae670d", nullptr},
    {13, 64, 64, 64, 1, 1, 64, 0x100ff,
     "add6067a1a62791226782b687538fc673d858b20b624756d8a6afce12a03b1b6",
     "cdcf1782c2eb9bd458477a0e9d8a69fcca5ef6a1e38bb1c4c0718ca23e5e81ff", nullptr},
    {14, 64, 64, 64, 1, 1, 64, 0x10000,
     "bdd383813f6b32ac3f445690aa83ce8dd07fb8f58b861bd5e755a9e0507665af",
     "88aa18a9fb093438458f2451116fce2ff0c77e9129a17428cbe2f299dd2a14ac", nullptr},
    {15, 64, 64, 64, 1, 1, 64, 0x0ffff,
     "44e5f323ecd42757a6bbd70187ffdf226551aedd46bc135d8e5d50d39e1b3388",
     "6c28fae38d40fa0e233e423e8f7d5a0265086b11ac1c3dcf3502ee2ec069ee2d", nullptr},
    {16, 64, 192, 64, 1, 1, 192, 0x00000,
     "c962865df0641466aa5f345a736a1af16e62dc81d8c1aeade74c929defb734b5",
     "3fc87186be61f59110c551f019949f0c772ba6e237e6f71a9a39f8408555f1c1", nullptr},
    {17, 128, 64, 128, 3, 3, 64, 0x0a5a5,
     "6b622c1fca6623df7a97530fe327ee62009ff699797cc3aa9820b6d70a9c2211",
     "260044b955d111119c71bda280b004bf76a17ab1fc8abd0f1e92dc6891cbd5c0", nullptr},
    {18, 64, 64, 64, 1, 1, 64, 0x00000,
     "f4588a9df9786befa0bd6e0952b69f580d24bf55df81a945b78035d8e5b6254c",
     "f68f7f88168c463b2d1d50479ef3c38bcc78a2edd55bd05ee918b2c172f21f67",
     "4828429bbecfe158c6bc8dc7361da327f000c910045c54734179cd6871d063bf"},
    {19, 192, 128, 256, 2, 2, 64, 0x00000,
     "679116394e13ecfebc6a7a648cfa536100a1a030f18ce7e80f8b01283441f938",
     "dffd25d70e74d1ec95af03eeca07427060dc629557bdf3b48af19d9010e14243",
     "0c7bdcfed38a1a478fb65ccb0f03f2fa62646b4a0e7b838cc20f8a0a210df4ec"},
    {20, 64, 64, 128, 2, 1, 64, 0x3ffff,
     "90371d9a837aa9c6debddfaf9164d6ba98ea1243cc9b608d7a6f138dadd8a702",
     "1c7a38d27ee0f593d45c2ab6585c39283130e8e4228f86799030f14003a51145",
     "4e2e602df4c5ad62dfa0bd070558c1a6013271ff3cdaa9d7260e72415250bcbe"},
    {21, 64, 64, 64, 1, 1, 64, 0x2aaaa,
     "861c9d262df39b3305653e79931fbd6627ca681d2b3c1e33ebcc1b80c95e2901",
     "cea38b5703f62f71c62249064b1fb7372c99a9196f4ad2073b488e98705823b4",
     "62ad7a6a22642c4921a4daa13ec4ab31f5c2e70ae07a0a9aa01dbb293523fb40"},
    {22, 64, 64, 64, 1, 1, 64, 0x15555,
     "3feb06a400ba5b4de1c6502caebb713b66ceaec968aa5255af33db23353f9b25",
     "8d797d4a05f118293df605a888b5fc540b95e5c45e61508a2c4596e01a0dd1e1",
     "d382dd0d71c56046a7f518611c6526783c35429dd8979c62287061301d7d4d3f"},
    {23, 64, 64, 64, 1, 1, 64, 0x0cccc,
     "baa2ec9b18743235683b1305c8df617c85f0b5a533bba0bf39abbca1d177b7c6",
     "dcde15ff8ec18cc88f94a2632f62338ec2917b3ee1b7ea6dfae4981d8674d8fc",
     "b53734b9a37ee6d629d20d00a9cfe5a3e9a534df8715ed9d3d19ec7c4232f774"},
    {24, 64, 64, 64, 1, 1, 64, 0x33333,
     "3a3b9c9eee79737998f66e23d5e458ac32a246b981c74a1a0ba1c43a52c5882d",
     "e7052258b85f7f361ed8f2eaa49b61ca868ada0affedea3a740d882814f6da43",
     "b94723fa6ca15a66b9a56b7a20329e7edd0845ae5b5755e0e0d1f4aa37ca6d21"},
    {25, 64, 64, 64, 1, 1, 64, 0x0f0f0,
     "676a57c2fd7c770858d4837dec52046a52e87df8def14a3e7cc78330f0598410",
     "450319571436a38fd2b45c23b70535cd338b55b3002a89df69d9b5a4360264a4",
     "c13f689d598399fe27632e449ebf5be43a8949d74e62f47e77182cdb775f73b9"},
    {26, 64, 64, 64, 1, 1, 64, 0x30f0f,
     "02788882e6448285c47cfac675c5148a9cbcf79b9c47aef38086f540f44217bc",
     "b5af3ad779fae05b6047e920207acd6243f2c4ebfdcd0cb510adb648cf596fa2",
     "cec1a86992a106fbc3eab0d95ba6010461cbef6c37d10b01f21673857837f5f4"},
    {27, 64, 64, 64, 1, 1, 64, 0x0ff00,
     "e3feae5fa9235052a9132219e9a5c368c317e1baedef07f027422cc83d3c7978",
     "9bcceec09ea67c6059d822b07c7ee3d6fc445ee44814dd29ac1188dfaea8e0cf",
     "1330d77088c93c8e78e2de2f01e8745581e8def90bc212b69431daa3ab733ce5"},
    {28, 64, 64, 64, 1, 1, 64, 0x300ff,
     "a95090cd942687957152b83aadd4787648fd011021913e1312d9ec5ad0bbae00",
     "6518db66df70545614c115c01617883206d57690ea1406912a8946efd424d3fe",
     "e2252e162485c74d376cbcd2a309abbce63d99f7b3129571fb7f7bda3e16b6eb"},
    {29, 64, 64, 64, 1, 1, 64, 0x30000,
     "0b97d0da47a9dfa9a329a134ae19ca9c3a0438d1391b47ad29279085506b2a37",
     "b56a9fef675111e03a151b11e1a523c95fd8d74a80664cc99c57a6b686bbbad3",
     "a91cbaa4d634f8bba5a293d90eb8bb4968eb3e743e112ce7edb1212e367b63fb"},
    {30, 64, 64, 64, 1, 1, 64, 0x0ffff,
     "2e23092b078818308c9623950c2880544f74753af3b05dbadcee6ae4927e0cb4",
     "f9d67df9cc1e008295473eea795c13ba40a3e67e13ab68d2588d213a2995cfb2",
     "229a2a06d7835c01f2ec6974b8bf610f6d4cfeba12fbea7d96b22a8f4cacfd6a"},
    {31, 64, 64, 64, 2, 2, 64, 0x2a5a5,
     "e491436d2011613124e960a2622a755962642f8eeaf5ad949df309080e6739ce",
     "8e2c1a6ca13679e4ca4433e960efa2201c1309e0f0a707154b7d244f7f43eb3a",
     "34b233eeee5412a57ae0664417bf020d9303b3a0b2adb8b68da7c9f00f6c6bb0"},
    {32, 64, 64, 64, 1, 1, 128, 0x00000,
     "e1e2ba42eb2d933a7a09bb85ebf091d7fdf9c75b5991a1a75f224228b8589e43",
     "d697857a17036ceaee4aaf5ca11444c4d2f3232aa2a8d61732c19b445f839f68",
     "4a93e778be2fba2cb55d42439bac466859321a86683be0077a57630028ca508a"},
    {33, 128, 64, 192, 1, 1, 64, 0x15555,
     "7fa4bc51f9489a19fdc6028fc7491371dc7c9d4d0ece57041ef9c4018e9f78c9",
     "8ff79dcb9fbcc4f6e551eda75362b65c680b756cde72218ef88dff45c13e684e",
     "74a208b32f38fb66604d61fd9ebaffddda72ee8812df0d8346811e16ad3aeee4"},
    {34, 128, 64, 192, 1, 1, 64, 0x2aaaa,
     "0adc3ae943b8f4f0e353eeaa692648499205d4b70fa554f466e7e49d7c9cd091",
     "f5264d8bba05eda66d67caaf8c0d6b96140dc3e4c97c39572943ada697929852",
     "7e1ef44a6c8ca88964ae717673cfc6c93127261e6c2db892011a99043804b523"},
};

#endif
