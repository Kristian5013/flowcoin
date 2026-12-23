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
};

static const struct model_case model_cases[] = {
    {1, 64, 64, 64, 1, 1, 64, 0x00000,
     "aadae0fcd8363b8f66751f03320922aa5ad14afe0aee0916810880bce153729f",
     "270d794c4f97a7df784661362a509c7c633a05d43fb87e280de0fbabff68e195"},
    {2, 192, 128, 256, 2, 2, 64, 0x00000,
     "911e605057ae02ac73719d6eed98f9f1d6bab77062372b43fb5314d64dab146b",
     "071583bb9dedfddddb426e87627e54e402cf19f11e7d921c3912f1449c21ecd7"},
    {3, 128, 64, 192, 1, 1, 128, 0x00000,
     "d3033cd8a74c4b61097adaaa1041fd2788124df7ce10c89461570a92bfd99836",
     "c7903ffaeb8f2eeafc2743fbba4530b2d4a420d65b3e471e494de5ceda43f7a2"},
    {4, 64, 64, 128, 2, 1, 64, 0x1ffff,
     "2fcbd181f21b5a1ae41ca5b9e7d25e2cfc2a5138fd85ef31c07e9c2e819691af",
     "92b6da944c1e0106262ad13e29f8f7280558484d9da6da004690037ceb9f48fd"},
    {5, 128, 128, 64, 1, 2, 64, 0x1ffff,
     "78c3221f88662d0704e0b48b6c8b6e562b14cf542adeaf47c63f2235b585756e",
     "89cc2e0628387a25d998a84b8d8787356a15f6997c83b967f54e061d009bf48d"},
    {6, 64, 64, 64, 1, 1, 64, 0x0aaaa,
     "0f771531d49d7a0f8b0ad99b22cd17f08532ab5974b8d7c64370918b54f3c370",
     "6b956b7b4b41f2b9060280821ab29b1a25d61bbd03475570ee0f6e7f9fda5999"},
    {7, 64, 64, 64, 1, 1, 64, 0x15555,
     "5d148cc63cbbfc2886d63901eddf3e10c3c970e7b8f67b85e9438d0538256677",
     "7bdafe398038cd74882a41a7e819e98f533370999ae8691c0950ae4d8f0655ba"},
    {8, 64, 64, 64, 1, 1, 64, 0x0cccc,
     "4252064a6bde4433377ae93210fb1aad974e936a367b73829d0642816cb6e8d3",
     "9bdd5534d3bbf6c1f27f379fbc697237a64b902cdcf7399acf4b661c21149356"},
    {9, 64, 64, 64, 1, 1, 64, 0x13333,
     "83bc5b71c4ab603d07d5e14912ed13e9c48db094e1d359b245ee28b8cf32cb14",
     "84e8c49d749f53efa895b094a39b438ebc772a9594cbd369575a11a85d02c289"},
    {10, 64, 64, 64, 1, 1, 64, 0x0f0f0,
     "879f5959829ce8762c8356a508bffd9e55b9a2a0643e63ac11994c46fbf29298",
     "4d09a6ebe9b80c5c79be5a80ea6f34484f9cd17ae4b7ab31a19af2fb8160c403"},
    {11, 64, 64, 64, 1, 1, 64, 0x10f0f,
     "dae9a79f27c392a896b1a926fb75b6a9772111899834b87a40637e838cc4cf0e",
     "d277c28f7ff73cf0a0a29093a84f615611e42fb7cb931476d3a08cf8f6d9826c"},
    {12, 64, 64, 64, 1, 1, 64, 0x0ff00,
     "da4405a190eb3b0a9de17b92477757c1c709dd526c4a406c639da82dff93b9fc",
     "91cdfca94d1e5587a68f6f38601fa18b8d66f6edcf6c81fc1d31ca90c1ae670d"},
    {13, 64, 64, 64, 1, 1, 64, 0x100ff,
     "add6067a1a62791226782b687538fc673d858b20b624756d8a6afce12a03b1b6",
     "cdcf1782c2eb9bd458477a0e9d8a69fcca5ef6a1e38bb1c4c0718ca23e5e81ff"},
    {14, 64, 64, 64, 1, 1, 64, 0x10000,
     "bdd383813f6b32ac3f445690aa83ce8dd07fb8f58b861bd5e755a9e0507665af",
     "88aa18a9fb093438458f2451116fce2ff0c77e9129a17428cbe2f299dd2a14ac"},
    {15, 64, 64, 64, 1, 1, 64, 0x0ffff,
     "44e5f323ecd42757a6bbd70187ffdf226551aedd46bc135d8e5d50d39e1b3388",
     "6c28fae38d40fa0e233e423e8f7d5a0265086b11ac1c3dcf3502ee2ec069ee2d"},
    {16, 64, 192, 64, 1, 1, 192, 0x00000,
     "c962865df0641466aa5f345a736a1af16e62dc81d8c1aeade74c929defb734b5",
     "3fc87186be61f59110c551f019949f0c772ba6e237e6f71a9a39f8408555f1c1"},
    {17, 128, 64, 128, 3, 3, 64, 0x0a5a5,
     "6b622c1fca6623df7a97530fe327ee62009ff699797cc3aa9820b6d70a9c2211",
     "260044b955d111119c71bda280b004bf76a17ab1fc8abd0f1e92dc6891cbd5c0"},
};

#endif
