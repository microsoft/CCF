// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#pragma once

#include "ccf/ds/hex.h"
#include "ccf/receipt.h"
#include "crypto/cbor_helpers.h"

#include <algorithm>
#include <crypto/cbor_tags.h>
#include <crypto/cose.h>
#include <crypto/cose_utils.h>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <tav/cbor.hpp>
#include <utility>
#include <variant>

namespace ccf::cose
{
  struct Sign1ProtectedHeader
  {
    int64_t alg{};
    std::optional<std::variant<int64_t, std::string>> cty;
    std::vector<std::vector<uint8_t>> x5chain;
    CwtClaims cwt;
  };

  static Sign1ProtectedHeader decode_sign1_protected_header(
    const tav::cbor::Value& phdr)
  {
    using namespace tav::cbor;
    Sign1ProtectedHeader hdr;

    hdr.alg = rethrow_with_msg(
      [&]() {
        return phdr.map_at(make_signed(ccf::cose::header::iana::ALG))
          .as_signed();
      },
      std::format(
        "Parse protected header alg({})", ccf::cose::header::iana::ALG));

    try
    {
      const auto& cty =
        phdr.map_at(make_signed(ccf::cose::header::iana::CONTENT_TYPE));
      try
      {
        hdr.cty = std::string(cty.as_string());
      }
      catch (const tav::Exception&)
      {
        hdr.cty = cty.as_signed();
      }
    }
    catch (const tav::Exception& err)
    {
      std::ignore = err; // optional field
    }

    hdr.x5chain = rethrow_with_msg(
      [&]() {
        const auto& x5chain_val =
          phdr.map_at(make_signed(ccf::cose::header::iana::X5CHAIN));
        return ccf::cose::utils::parse_x5chain(x5chain_val);
      },
      std::format(
        "Parse protected header x5chain({})",
        ccf::cose::header::iana::X5CHAIN));

    decode_cwt_claims(phdr, hdr.cwt);

    return hdr;
  }

  struct CcfClaims
  {
    std::string txid;
  };

  struct CcfCoseReceiptPhdr
  {
    int64_t alg{};
    std::vector<uint8_t> kid;
    CwtClaims cwt{};
    CcfClaims ccf{};
    int vds{};
  };

  struct Leaf
  {
    std::vector<uint8_t> write_set_digest;
    std::string commit_evidence;
    std::vector<uint8_t> claims_digest;
  };

  // Each element is (left, sibling digest), where left is non-zero if the
  // sibling is on the left.
  using MerklePath = std::vector<std::pair<int64_t, std::vector<uint8_t>>>;

  // Maximum commit evidence size, draft-ietf-scitt-receipts-ccf-profile-06.
  static constexpr size_t MAX_COMMIT_EVIDENCE_SIZE = 1024;

  struct MerkleProof
  {
    Leaf leaf;
    MerklePath path;
  };

  struct CcfCoseReceipt
  {
    CcfCoseReceiptPhdr phdr;
    std::vector<uint8_t> merkle_root;
    std::vector<uint8_t> claims_digest;
  };

  static void validate_sha256_bytes(
    std::span<const uint8_t> bytes, std::string_view field)
  {
    if (bytes.size() != ccf::crypto::Sha256Hash::SIZE)
    {
      throw COSEDecodeError(std::format(
        "Unsupported {} size: {} (expected {})",
        field,
        bytes.size(),
        ccf::crypto::Sha256Hash::SIZE));
    }
  }

  static ccf::crypto::Sha256Hash sha256_from_bytes(
    std::span<const uint8_t> bytes, std::string_view field)
  {
    validate_sha256_bytes(bytes, field);
    const std::span<const uint8_t, ccf::crypto::Sha256Hash::SIZE> fixed{
      bytes.data(), ccf::crypto::Sha256Hash::SIZE};
    return ccf::crypto::Sha256Hash::from_span(fixed);
  }

  static ccf::crypto::Sha256Hash fold_merkle_path(
    ccf::crypto::Sha256Hash digest, const MerklePath& path)
  {
    for (const auto& [left, sibling_bytes] : path)
    {
      const auto sibling =
        sha256_from_bytes(sibling_bytes, "Merkle proof sibling");
      digest = left != 0 ? ccf::crypto::Sha256Hash(sibling, digest) :
                           ccf::crypto::Sha256Hash(digest, sibling);
    }

    return digest;
  }

  static std::vector<uint8_t> recompute_merkle_root(const MerkleProof& proof)
  {
    auto ce_digest = ccf::crypto::Sha256Hash(proof.leaf.commit_evidence);

    const auto leaf_digest = ccf::crypto::Sha256Hash(
      sha256_from_bytes(
        proof.leaf.write_set_digest, "Merkle proof write set digest"),
      ce_digest,
      sha256_from_bytes(
        proof.leaf.claims_digest, "Merkle proof claims digest"));

    const auto root = fold_merkle_path(leaf_digest, proof.path);
    return {root.h.begin(), root.h.end()};
  }

  static void validate_array_size(
    const tav::cbor::Value& value, size_t size, std::string_view field)
  {
    if (value.kind() != tav::cbor::Kind::ARRAY || value.size() != size)
    {
      throw COSEDecodeError(
        std::format("{} must be an array of {} elements", field, size));
    }
  }

  static MerklePath decode_proof_path(const tav::cbor::Value& path)
  {
    using namespace tav::cbor;

    if (path.kind() != Kind::ARRAY)
    {
      throw COSEDecodeError("Merkle proof path must be an array");
    }

    MerklePath decoded;
    for (size_t i = 0; i < path.size(); ++i)
    {
      const auto link = path.array_at(i);
      validate_array_size(link, 2, "Merkle proof path element");
      const auto left = simple_to_boolean(link.array_at(0).as_simple());
      const auto digest = link.array_at(1).as_bytes();
      validate_sha256_bytes(digest, "Merkle proof sibling");
      decoded.emplace_back(
        left, std::vector<uint8_t>(digest.begin(), digest.end()));
    }

    return decoded;
  }

  // Encodes an inclusion proof as carried in the unprotected header of CCF
  // COSE receipts: {1: [write_set_digest, commit_evidence, claims_digest],
  // 2: [[left, sibling digest], ...]}
  static std::vector<uint8_t> encode_merkle_proof(const MerkleProof& proof)
  {
    using namespace tav::cbor;

    std::vector<Value> leaf;
    leaf.push_back(make_bytes(proof.leaf.write_set_digest));
    leaf.push_back(make_string(proof.leaf.commit_evidence));
    leaf.push_back(make_bytes(proof.leaf.claims_digest));

    std::vector<Value> path;
    for (const auto& [left, sibling] : proof.path)
    {
      std::vector<Value> element;
      element.push_back(make_simple(boolean_to_simple(left != 0)));
      element.push_back(make_bytes(sibling));
      path.push_back(make_array(std::move(element)));
    }

    std::vector<MapItem> encoded;
    encoded.emplace_back(
      make_signed(
        std::to_underlying(ccf::MerkleProofLabel::MERKLE_PROOF_LEAF_LABEL)),
      make_array(std::move(leaf)));
    encoded.emplace_back(
      make_signed(
        std::to_underlying(ccf::MerkleProofLabel::MERKLE_PROOF_PATH_LABEL)),
      make_array(std::move(path)));
    return make_map(std::move(encoded)).nondet_serialize();
  }

  static void decode_ccf_claims(const tav::cbor::Value& cbor, CcfClaims& claims)
  {
    using namespace tav::cbor;

    const auto ccf_claims = rethrow_with_msg(
      [&]() {
        return cbor.map_at(make_string(ccf::cose::header::custom::CCF_V1));
      },
      "Parse CCF claims map");

    claims.txid = rethrow_with_msg(
      [&]() {
        return ccf_claims.map_at(make_string(ccf::cose::header::custom::TX_ID))
          .as_string();
      },
      std::format(
        "Parse CCF claims TxID ({}) field", ccf::cose::header::custom::TX_ID));
  }

  static CcfCoseReceiptPhdr decode_ccf_receipt_phdr(tav::cbor::Value& cbor)
  {
    using namespace tav::cbor;

    CcfCoseReceiptPhdr phdr{};

    phdr.alg = rethrow_with_msg(
      [&]() {
        return cbor.map_at(make_signed(ccf::cose::header::iana::ALG))
          .as_signed();
      },
      std::format(
        "Parse protected header alg({})", ccf::cose::header::iana::ALG));

    rethrow_with_msg(
      [&]() {
        const auto& bytes =
          cbor.map_at(make_signed(ccf::cose::header::iana::KID)).as_bytes();
        phdr.kid.assign(bytes.begin(), bytes.end());
      },
      std::format(
        "Parse protected header kid({})", ccf::cose::header::iana::KID));

    const auto vds = rethrow_with_msg(
      [&]() {
        return cbor.map_at(make_signed(ccf::cose::header::iana::VDS))
          .as_signed();
      },
      std::format(
        "Parse protected header vds({})", ccf::cose::header::iana::VDS));

    if (vds != ccf::cose::value::CCF_LEDGER_SHA256)
    {
      throw COSEDecodeError(
        std::format("Unsupported vds value ({}) in protected header", vds));
    }

    phdr.vds = static_cast<int>(vds);

    decode_cwt_claims(cbor, phdr.cwt);
    decode_ccf_claims(cbor, phdr.ccf);

    return phdr;
  }

  static std::vector<MerkleProof> decode_merkle_proofs(
    const tav::cbor::Value& cbor)
  {
    using namespace tav::cbor;

    validate_array_size(cbor, 4, "COSE_Sign1");
    if (
      cbor.array_at(2).kind() != Kind::SIMPLE ||
      cbor.array_at(2).as_simple() != SimpleValue::Null)
    {
      throw COSEDecodeError("COSE receipt payload must be detached");
    }

    const auto uhdr = rethrow_with_msg(
      [&]() { return cbor.array_at(1); }, "Parse unprotected header map");

    const auto vdp = rethrow_with_msg(
      [&]() { return uhdr.map_at(make_signed(ccf::cose::header::iana::VDP)); },
      std::format("Parse vdp() map", ccf::cose::header::iana::VDP));

    if (vdp.kind() != Kind::MAP)
    {
      throw COSEDecodeError("Verifiable proofs must be a map");
    }

    bool has_consistency_proofs = false;
    for (size_t i = 0; i < vdp.size(); ++i)
    {
      const auto key = rethrow_with_msg(
        [&]() { return vdp.map_key_at(i).as_signed(); },
        "Parse verifiable proof type");
      if (key == ccf::cose::header::iana::CONSISTENCY_PROOFS)
      {
        has_consistency_proofs = true;
      }
      else if (key != ccf::cose::header::iana::INCLUSION_PROOFS)
      {
        throw COSEDecodeError("Unsupported verifiable proof type");
      }

      const auto array = vdp.map_value_at(i);
      // Value::empty() reports a moved-from handle, not an empty container.
      // NOLINTNEXTLINE(readability-container-size-empty)
      if (array.kind() != Kind::ARRAY || array.size() == 0)
      {
        throw COSEDecodeError("Proofs must be a non-empty array");
      }
    }

    const auto proofs_array = rethrow_with_msg(
      [&]() {
        return vdp.map_at(
          make_signed(ccf::cose::header::iana::INCLUSION_PROOFS));
      },
      "Parse inclusion proofs");

    std::vector<MerkleProof> proofs;
    std::vector<uint8_t> root;

    for (size_t i = 0; i < proofs_array.size(); ++i)
    {
      auto cbor_proof = rethrow_with_msg(
        [&]() { return nondet_parse(proofs_array.array_at(i).as_bytes()); },
        "Parse an encoded proof");

      if (cbor_proof.kind() != Kind::MAP || cbor_proof.size() != 2)
      {
        throw COSEDecodeError(
          "Inclusion proof must be a map with leaf and path");
      }

      const auto leaf = rethrow_with_msg(
        [&]() {
          return cbor_proof.map_at(make_signed(std::to_underlying(
            ccf::MerkleProofLabel::MERKLE_PROOF_LEAF_LABEL)));
        },
        "Parse proof: leaf");

      validate_array_size(leaf, 3, "Merkle proof leaf");
      MerkleProof proof;

      rethrow_with_msg(
        [&]() {
          const auto& bytes =
            leaf.array_at(std::to_underlying(ccf::MerkleProofPathBranch::LEFT))
              .as_bytes();
          validate_sha256_bytes(bytes, "Merkle proof write set digest");
          proof.leaf.write_set_digest.assign(bytes.begin(), bytes.end());
        },
        "Parse leaf at wsd");

      proof.leaf.commit_evidence = rethrow_with_msg(
        [&]() {
          return leaf
            .array_at(std::to_underlying(ccf::MerkleProofPathBranch::RIGHT))
            .as_string();
        },
        "Parse leaf at ce");

      if (
        proof.leaf.commit_evidence.empty() ||
        proof.leaf.commit_evidence.size() > MAX_COMMIT_EVIDENCE_SIZE)
      {
        throw COSEDecodeError(std::format(
          "Merkle proof commit evidence must contain 1 to {} UTF-8 bytes",
          MAX_COMMIT_EVIDENCE_SIZE));
      }

      rethrow_with_msg(
        [&]() {
          const auto& bytes = leaf.array_at(2).as_bytes();
          validate_sha256_bytes(bytes, "Merkle proof claims digest");
          proof.leaf.claims_digest.assign(bytes.begin(), bytes.end());
        },
        "Parse leaf at cd");

      const auto cbor_path = rethrow_with_msg(
        [&]() {
          return cbor_proof.map_at(make_signed(std::to_underlying(
            ccf::MerkleProofLabel::MERKLE_PROOF_PATH_LABEL)));
        },
        "Parse proof: path");

      proof.path = rethrow_with_msg(
        [&]() { return decode_proof_path(cbor_path); }, "Parse proof: path");

      auto proof_root = recompute_merkle_root(proof);
      if (proofs.empty())
      {
        root = std::move(proof_root);
      }
      else if (proof_root != root)
      {
        throw COSEDecodeError(
          "Inconsistent Merkle roots computed from COSE receipt proofs");
      }

      proofs.push_back(std::move(proof));
    }

    if (has_consistency_proofs)
    {
      const auto consistency_proofs = rethrow_with_msg(
        [&]() {
          return vdp.map_at(
            make_signed(ccf::cose::header::iana::CONSISTENCY_PROOFS));
        },
        "Parse consistency proofs");
      for (size_t i = 0; i < consistency_proofs.size(); ++i)
      {
        const auto cbor_proof = rethrow_with_msg(
          [&]() {
            return nondet_parse(consistency_proofs.array_at(i).as_bytes());
          },
          "Parse an encoded consistency proof");

        if (cbor_proof.kind() != Kind::MAP || cbor_proof.size() != 2)
        {
          throw COSEDecodeError(
            "Consistency proof must be a map with anchor and path");
        }

        const auto anchor = rethrow_with_msg(
          [&]() {
            return sha256_from_bytes(
              cbor_proof
                .map_at(make_signed(std::to_underlying(
                  ccf::ConsistencyProofLabel::CONSISTENCY_PROOF_ANCHOR_LABEL)))
                .as_bytes(),
              "Consistency proof anchor");
          },
          "Parse consistency proof: anchor");

        const auto path = rethrow_with_msg(
          [&]() {
            return decode_proof_path(
              cbor_proof.map_at(make_signed(std::to_underlying(
                ccf::ConsistencyProofLabel::CONSISTENCY_PROOF_PATH_LABEL))));
          },
          "Parse consistency proof: path");

        if (path.empty() || path.front().first != 0)
        {
          throw COSEDecodeError(
            "Consistency proof must start with a right sibling");
        }

        const auto newer_root = fold_merkle_path(anchor, path);
        if (!std::ranges::equal(newer_root.h, root))
        {
          throw COSEDecodeError(
            "Inconsistent Merkle roots computed from inclusion and consistency "
            "proofs");
        }
      }
    }

    return proofs;
  }

  static CcfCoseReceipt decode_ccf_receipt(
    const std::vector<uint8_t>& cose_sign1, bool recompute_root)
  {
    using namespace tav::cbor;

    auto cose_cbor = rethrow_with_msg(
      [&]() { return nondet_parse(cose_sign1); }, "Parse COSE CBOR");

    const auto cose_envelope = rethrow_with_msg(
      [&]() { return cose_cbor.tag_at(ccf::cbor::tag::COSE_SIGN_1); },
      "Parse COSE tag");
    validate_array_size(cose_envelope, 4, "COSE_Sign1");

    const auto phdr_raw = rethrow_with_msg(
      [&]() { return cose_envelope.array_at(0); },
      "Parse raw protected header");

    auto phdr = rethrow_with_msg(
      [&]() { return nondet_parse(phdr_raw.as_bytes()); },
      "Parse protected header");

    rethrow_with_msg(
      [&]() { (void)cose_envelope.array_at(3).as_bytes(); }, "Parse signature");

    CcfCoseReceipt receipt;

    receipt.phdr = decode_ccf_receipt_phdr(phdr);

    if (recompute_root)
    {
      // decode_merkle_proofs() guarantees at least one inclusion proof, and
      // that all proofs recompute the same root.
      const auto proofs = decode_merkle_proofs(cose_envelope);
      receipt.merkle_root = recompute_merkle_root(proofs[0]);
      receipt.claims_digest = proofs[0].leaf.claims_digest;
      for (size_t i = 1; i < proofs.size(); ++i)
      {
        if (proofs[i].leaf.claims_digest != receipt.claims_digest)
        {
          throw COSEDecodeError(std::format(
            "Claims from proofs don't match: {} != {}",
            ds::to_hex(receipt.claims_digest),
            ds::to_hex(proofs[i].leaf.claims_digest)));
        }
      }
    }

    return receipt;
  }
}