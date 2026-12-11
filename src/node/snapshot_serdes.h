// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/cose.h"
#include "ccf/crypto/cose_verifier.h"
#include "ccf/crypto/pem.h"
#include "crypto/cose.h"
#include "ds/internal_logger.h"
#include "ds/serialized.h"
#include "kv/kv_types.h"
#include "kv/serialised_entry_format.h"
#include "kv/store.h"
#include "node/cose_common.h"
#include "node/history.h"
#include "node/rpc/network_identity_chain_helpers.h"
#include "node/snapshot_verification_info.h"
#include "service/tables/identity_types.h"

#include <algorithm>
#include <format>
#include <istream>
#include <map>
#include <nlohmann/json.hpp>
#include <optional>
#include <tav/cbor.hpp>
#include <utility>

namespace ccf
{
  struct StartupSnapshotInfo
  {
    ccf::kv::Version seqno;
    std::vector<uint8_t> raw;

    StartupSnapshotInfo(ccf::kv::Version s, std::vector<uint8_t>&& r) :
      seqno(s),
      raw(std::move(r))
    {}
  };

  struct SnapshotSegments
  {
    std::span<const uint8_t> header_and_body;
    std::span<const uint8_t> receipt;
  };

  static size_t snapshot_receipt_offset(
    const ccf::kv::SerialisedEntryHeader& header, size_t snapshot_size)
  {
    if (header.size == 0)
    {
      throw std::logic_error("Snapshot transaction size should not be zero");
    }

    if (
      snapshot_size < sizeof(header) ||
      header.size > snapshot_size - sizeof(header))
    {
      throw std::invalid_argument(std::format(
        "Snapshot transaction header claims body size {} which exceeds "
        "available buffer size {}",
        static_cast<size_t>(header.size),
        snapshot_size));
    }

    const auto receipt_offset = sizeof(header) + header.size;
    if (receipt_offset == snapshot_size)
    {
      throw std::logic_error("No receipt included in snapshot");
    }

    return receipt_offset;
  }

  static SnapshotSegments separate_segments(
    const std::vector<uint8_t>& snapshot)
  {
    const auto* data = snapshot.data();
    auto size = snapshot.size();
    const auto header =
      serialized::peek<ccf::kv::SerialisedEntryHeader>(data, size);
    const auto receipt_offset = snapshot_receipt_offset(header, size);
    return {
      .header_and_body = std::span(snapshot).first(receipt_offset),
      .receipt = std::span(snapshot).subspan(receipt_offset)};
  }

  static void verify_snapshot_digest(
    std::span<const uint8_t> header_and_body,
    const ccf::crypto::Sha256Hash& claims_digest)
  {
    const auto digest =
      ccf::crypto::Sha256Hash(header_and_body.data(), header_and_body.size());
    if (digest != claims_digest)
    {
      throw std::logic_error(std::format(
        "Snapshot digest ({}) does not match receipt claim ({})",
        digest,
        claims_digest));
    }
  }

  static std::vector<uint8_t> read_snapshot_receipt(std::istream& input)
  {
    input.seekg(0, std::ios::end);
    const auto end = input.tellg();
    if (end < 0)
    {
      throw std::logic_error("Could not determine recovery snapshot size");
    }
    const auto file_size = static_cast<size_t>(end);
    input.seekg(0);
    ccf::kv::SerialisedEntryHeader header;
    if (!input.read(reinterpret_cast<char*>(&header), sizeof(header)))
    {
      throw std::logic_error("Could not read recovery snapshot header");
    }
    const auto receipt_offset = snapshot_receipt_offset(header, file_size);
    input.seekg(receipt_offset);
    std::vector<uint8_t> receipt_bytes(file_size - receipt_offset);
    if (!input.read(
          reinterpret_cast<char*>(receipt_bytes.data()), receipt_bytes.size()))
    {
      throw std::logic_error("Could not read recovery snapshot receipt");
    }
    return receipt_bytes;
  }

  static void verify_snapshot_seqno(
    const SnapshotSegments& segments,
    const std::shared_ptr<ccf::kv::AbstractTxEncryptor>& encryptor,
    ccf::kv::Version expected_seqno)
  {
    auto deserialiser = ccf::kv::RawKvStoreDeserialiser(
      encryptor, ccf::kv::SecurityDomain::PUBLIC);
    ccf::kv::Term term = 0;
    ccf::kv::EntryFlags flags = {};
    const auto snapshot_seqno = deserialiser.init(
      segments.header_and_body.data(),
      segments.header_and_body.size(),
      term,
      flags,
      false);
    if (!snapshot_seqno.has_value())
    {
      throw std::logic_error("Failed to read version from recovery snapshot");
    }
    if (*snapshot_seqno != expected_seqno)
    {
      throw std::logic_error(std::format(
        "Recovery snapshot body is at seqno {}, but its file name claims {}",
        *snapshot_seqno,
        expected_seqno));
    }
  }

  static std::vector<uint8_t> validate_snapshot_endorsement_chain(
    const std::vector<CollectedCoseEndorsement>& collected,
    std::span<const uint8_t> target_key,
    ccf::kv::Version snapshot_seqno)
  {
    if (collected.empty())
    {
      return {target_key.begin(), target_key.end()};
    }

    std::vector<uint8_t> snapshot_signer_key(
      target_key.begin(), target_key.end());
    std::vector<uint8_t> previous_endorsing_key;
    for (size_t i = 0; i < collected.size(); ++i)
    {
      const auto& [write_version, endorsement] = collected[i];
      if (!endorsement.endorsement_epoch_end.has_value())
      {
        throw std::logic_error(std::format(
          "Unexpected self-endorsement after snapshot at {}",
          endorsement.endorsement_epoch_begin.to_str()));
      }
      if (has_ill_formed_epoch_range(endorsement))
      {
        throw std::logic_error(std::format(
          "Collected endorsement has an ill-formed epoch range {} - {}",
          endorsement.endorsement_epoch_begin.to_str(),
          format_epoch(endorsement.endorsement_epoch_end)));
      }

      const auto [from, to] =
        ccf::crypto::extract_cose_endorsement_validity(endorsement.endorsement);
      if (
        from != endorsement.endorsement_epoch_begin.to_str() ||
        to != endorsement.endorsement_epoch_end->to_str())
      {
        throw std::logic_error("Snapshot endorsement epoch does not match");
      }

      if (i != 0)
      {
        const auto& previous = collected[i - 1];
        verify_endorsements_connected(endorsement, previous.endorsement);
      }

      const auto endorsed_key = verify_cose_endorsement_signature(
        endorsement.endorsement, endorsement.endorsing_key);
      if (
        endorsement.endorsement_epoch_end.has_value() &&
        endorsement.endorsement_epoch_begin.seqno <= snapshot_seqno &&
        snapshot_seqno <= endorsement.endorsement_epoch_end->seqno)
      {
        snapshot_signer_key = endorsed_key;
      }
      if (
        !previous_endorsing_key.empty() &&
        endorsed_key != previous_endorsing_key)
      {
        throw std::logic_error(std::format(
          "Collected endorsement at {} does not endorse the preceding "
          "service "
          "identity",
          write_version));
      }
      previous_endorsing_key = endorsement.endorsing_key;
    }

    if (
      previous_endorsing_key.size() != target_key.size() ||
      !std::equal(
        previous_endorsing_key.begin(),
        previous_endorsing_key.end(),
        target_key.begin()))
    {
      throw std::logic_error(
        "Newest collected endorsement is not signed by the configured "
        "previous service identity");
    }

    const auto& oldest = collected.front().endorsement;
    if (oldest.endorsement_epoch_begin.seqno > snapshot_seqno)
    {
      throw std::logic_error(std::format(
        "Oldest collected endorsement range {} - {} does not cover snapshot "
        "seqno {}",
        oldest.endorsement_epoch_begin.to_str(),
        format_epoch(oldest.endorsement_epoch_end),
        snapshot_seqno));
    }

    return snapshot_signer_key;
  }

  // Seqno from which every snapshot has a PQ receipt which verifies under
  // pq_identity_key through pq_endorsements: the start of the oldest service
  // they endorse or, without any, of the service which self-endorsed that key.
  // Unset if neither is authentic.
  static std::optional<ccf::kv::Version> pq_snapshot_receipts_start(
    const std::vector<CollectedCoseEndorsement>& pq_endorsements,
    const std::optional<ccf::CoseEndorsement>& pq_self_endorsement,
    std::span<const uint8_t> pq_identity_key)
  {
    try
    {
      if (!pq_endorsements.empty())
      {
        const auto from =
          pq_endorsements.front().endorsement.endorsement_epoch_begin.seqno;
        std::ignore = validate_snapshot_endorsement_chain(
          pq_endorsements, pq_identity_key, from);
        return from;
      }
      if (pq_self_endorsement.has_value())
      {
        validate_self_endorsement(
          pq_self_endorsement.value(),
          pq_self_endorsement->endorsement_epoch_begin,
          pq_identity_key,
          [](std::span<const uint8_t> key) {
            return ccf::crypto::Sha256Hash(key.data(), key.size()).hex_str();
          });
        return pq_self_endorsement->endorsement_epoch_begin.seqno;
      }
    }
    catch (const std::exception& e)
    {
      LOG_FAIL_FMT(
        "PQ service identity endorsements are not served to joining nodes: {}",
        e.what());
    }
    return std::nullopt;
  }

  // Whether the service which introduced the PQ identity that pq_endorsements
  // lead back to from pq_identity_key did so after seqno: it self-endorsed the
  // oldest key which they endorse, or pq_identity_key itself without any.
  // A snapshot at seqno then has no PQ receipt of that identity.
  static bool pq_identity_introduced_after(
    const std::vector<CollectedCoseEndorsement>& pq_endorsements,
    const std::optional<ccf::CoseEndorsement>& pq_self_endorsement,
    std::span<const uint8_t> pq_identity_key,
    ccf::kv::Version seqno)
  {
    if (!pq_self_endorsement.has_value())
    {
      return false;
    }
    const auto from = pq_self_endorsement->endorsement_epoch_begin;
    if (from.seqno <= seqno)
    {
      return false;
    }
    if (
      !pq_endorsements.empty() &&
      pq_endorsements.front().endorsement.endorsement_epoch_begin != from)
    {
      return false;
    }
    const auto key = validate_snapshot_endorsement_chain(
      pq_endorsements, pq_identity_key, from.seqno);
    validate_self_endorsement(
      *pq_self_endorsement, from, key, [](std::span<const uint8_t> der) {
        return ccf::crypto::Sha256Hash(der.data(), der.size()).hex_str();
      });
    return true;
  }

  static std::vector<uint8_t> validate_recovery_snapshot_endorsement_chain(
    const std::vector<CollectedCoseEndorsement>& collected,
    std::span<const uint8_t> target_key,
    ccf::kv::Version snapshot_seqno)
  {
    if (collected.empty())
    {
      throw std::logic_error(
        "No previous service identity endorsements were found after the "
        "snapshot");
    }
    for (size_t i = 0; i < collected.size(); ++i)
    {
      const auto& [write_version, endorsement] = collected[i];
      if (write_version <= snapshot_seqno)
      {
        throw std::logic_error(std::format(
          "Collected endorsement write at {} is not after snapshot seqno {}",
          write_version,
          snapshot_seqno));
      }
      if (
        i != 0 &&
        endorsement.previous_version != collected[i - 1].write_version)
      {
        throw std::logic_error(
          "Collected endorsement does not point to the previous collected "
          "endorsement");
      }
    }
    const auto& oldest = collected.front().endorsement;
    if (
      !oldest.previous_version.has_value() ||
      *oldest.previous_version > snapshot_seqno)
    {
      throw std::logic_error(
        "Oldest collected endorsement does not point to an endorsement at "
        "or before the snapshot");
    }
    if (
      !oldest.endorsement_epoch_end.has_value() ||
      oldest.endorsement_epoch_end->seqno < snapshot_seqno)
    {
      throw std::logic_error(
        "Oldest collected endorsement does not cover the snapshot");
    }
    return validate_snapshot_endorsement_chain(
      collected, target_key, snapshot_seqno);
  }

  // COSE receipts of a snapshot's evidence transaction, one per service
  // signing identity which signed it
  using SnapshotReceipts = std::map<IdentityType, std::vector<uint8_t>>;

  // Snapshot receipts follow the snapshot as a CBOR map:
  //
  //   snapshot-receipts = {
  //     0 => bstr .cbor COSE_Sign1_Tagged,   ; CLASSICAL
  //     ? 1 => bstr .cbor COSE_Sign1_Tagged, ; PQ
  //   }
  static std::vector<uint8_t> serialise_snapshot_receipts(
    const SnapshotReceipts& receipts)
  {
    if (!receipts.contains(IdentityType::CLASSICAL))
    {
      throw std::logic_error("Snapshot receipts have no CLASSICAL receipt");
    }

    std::vector<tav::cbor::MapItem> entries;
    entries.reserve(receipts.size());
    for (const auto& [identity_type, receipt] : receipts)
    {
      entries.emplace_back(
        tav::cbor::make_signed(
          static_cast<int64_t>(std::to_underlying(identity_type))),
        tav::cbor::make_bytes(receipt));
    }
    return tav::cbor::make_map(std::move(entries)).det_serialize();
  }

  // Snapshots written by 7.x carry a single COSE_Sign1 receipt, of the
  // CLASSICAL identity, rather than a map
  static SnapshotReceipts deserialise_snapshot_receipts(
    std::span<const uint8_t> raw)
  {
    if (raw.empty())
    {
      throw std::logic_error("Empty snapshot receipt");
    }

    constexpr uint8_t ENCODED_COSE_SIGN1_TAG = 0xD2;
    if (raw[0] == ENCODED_COSE_SIGN1_TAG)
    {
      return {{IdentityType::CLASSICAL, {raw.begin(), raw.end()}}};
    }

    constexpr uint8_t CBOR_MAJOR_TYPE_MASK = 0xE0;
    constexpr uint8_t CBOR_MAJOR_TYPE_MAP = 0xA0;
    if ((raw[0] & CBOR_MAJOR_TYPE_MASK) != CBOR_MAJOR_TYPE_MAP)
    {
      throw std::logic_error(
        "Snapshot receipt is not a COSE_Sign1 receipt or a map of COSE_Sign1 "
        "receipts");
    }

    SnapshotReceipts receipts;
    try
    {
      const auto map = tav::cbor::nondet_parse(raw);
      for (size_t i = 0; i < map.size(); ++i)
      {
        const auto key = map.map_key_at(i);
        if (key.kind() != tav::cbor::Kind::SIGNED)
        {
          throw std::logic_error(
            "Snapshot receipts are not keyed by identity type");
        }
        IdentityType identity_type = IdentityType::CLASSICAL;
        switch (key.as_signed())
        {
          case static_cast<int64_t>(IdentityType::CLASSICAL):
          {
            break;
          }
          case static_cast<int64_t>(IdentityType::PQ):
          {
            identity_type = IdentityType::PQ;
            break;
          }
          default:
          {
            throw std::logic_error(std::format(
              "Snapshot receipts have an unknown identity type {}",
              key.as_signed()));
          }
        }
        const auto receipt = map.map_value_at(i).as_bytes();
        if (!receipts.try_emplace(identity_type, receipt.begin(), receipt.end())
               .second)
        {
          throw std::logic_error(std::format(
            "Snapshot receipts have several {} receipts", identity_type));
        }
      }
    }
    catch (const tav::Exception& e)
    {
      throw std::logic_error(
        std::format("Failed to parse snapshot receipts: {}", e.what()));
    }

    if (!receipts.contains(IdentityType::CLASSICAL))
    {
      throw std::logic_error("Snapshot receipts have no CLASSICAL receipt");
    }

    return receipts;
  }

  struct DecodedSnapshotReceipts
  {
    // COSE_Sign1 receipt of the CLASSICAL identity, which authenticates the
    // snapshot
    std::vector<uint8_t> classical_receipt;
    // COSE_Sign1 receipt of the PQ identity, if the snapshot has one
    std::optional<std::vector<uint8_t>> pq_receipt;
    // Root signed by every receipt
    std::vector<uint8_t> merkle_root;
    // Snapshot digest claimed by every receipt
    ccf::crypto::Sha256Hash claims_digest;
  };

  static bool is_mldsa_cose_alg(int64_t alg)
  {
    return alg == ccf::cose::alg::ML_DSA_44 ||
      alg == ccf::cose::alg::ML_DSA_65 || alg == ccf::cose::alg::ML_DSA_87;
  }

  // Decodes the receipts of a snapshot and checks that they are receipts of
  // the same evidence in the same signed tree, each of the algorithm family
  // of its identity type. No signature is verified here: the caller verifies
  // the CLASSICAL one, and the PQ one when it holds a trusted PQ identity.
  static DecodedSnapshotReceipts decode_snapshot_receipts(
    std::span<const uint8_t> raw)
  {
    auto receipts = deserialise_snapshot_receipts(raw);

    std::optional<ccf::cose::CcfCoseReceipt> reference = std::nullopt;
    for (const auto& [identity_type, receipt_bytes] : receipts)
    {
      auto receipt =
        ccf::cose::decode_ccf_receipt(receipt_bytes, /* recompute_root */ true);

      if (
        is_mldsa_cose_alg(receipt.phdr.alg) !=
        (identity_type == IdentityType::PQ))
      {
        throw std::logic_error(std::format(
          "{} snapshot receipt has unexpected signature algorithm {}",
          identity_type,
          receipt.phdr.alg));
      }
      if (receipt.claims_digest.size() != ccf::crypto::Sha256Hash::SIZE)
      {
        throw std::logic_error("Invalid snapshot receipt claims digest size");
      }

      // std::map iterates CLASSICAL first, so it is the reference
      if (!reference.has_value())
      {
        reference = std::move(receipt);
      }
      else if (
        receipt.merkle_root != reference->merkle_root ||
        receipt.claims_digest != reference->claims_digest ||
        receipt.phdr.ccf.txid != reference->phdr.ccf.txid)
      {
        throw std::logic_error(std::format(
          "{} snapshot receipt does not match the CLASSICAL snapshot receipt",
          identity_type));
      }
    }

    if (!reference.has_value())
    {
      throw std::logic_error("Snapshot has no receipts");
    }

    std::optional<std::vector<uint8_t>> pq_receipt = std::nullopt;
    if (const auto it = receipts.find(IdentityType::PQ); it != receipts.end())
    {
      pq_receipt = std::move(it->second);
    }

    return {
      .classical_receipt = std::move(receipts.at(IdentityType::CLASSICAL)),
      .pq_receipt = std::move(pq_receipt),
      .merkle_root = std::move(reference->merkle_root),
      .claims_digest = ccf::crypto::Sha256Hash::from_span(
        std::span(reference->claims_digest)
          .first<ccf::crypto::Sha256Hash::SIZE>())};
  }

  static void verify_snapshot(
    const SnapshotSegments& segments,
    const std::optional<std::vector<uint8_t>>& prev_service_identity =
      std::nullopt)
  {
    LOG_INFO_FMT(
      "Deserialising snapshot receipt (size: {}).", segments.receipt.size());
    constexpr size_t max_printed_size = 1024;
    if (segments.receipt.size() > max_printed_size)
    {
      LOG_INFO_FMT(
        "Receipt size ({}) exceeds max printed size ({}), only printing "
        "first {} bytes",
        segments.receipt.size(),
        max_printed_size,
        max_printed_size);
    }
    auto printed_size =
      std::min<size_t>(segments.receipt.size(), max_printed_size);
    LOG_INFO_FMT(
      "{}",
      ds::to_hex(
        segments.receipt.data(), segments.receipt.data() + printed_size));

    const auto receipts = decode_snapshot_receipts(segments.receipt);
    verify_snapshot_digest(segments.header_and_body, receipts.claims_digest);

    if (prev_service_identity)
    {
      auto verifier = ccf::crypto::make_cose_verifier_from_pem_cert(
        ccf::crypto::Pem(*prev_service_identity));
      if (!verifier->verify_detached(
            receipts.classical_receipt, receipts.merkle_root))
      {
        throw std::logic_error(
          "Previous service identity does not match the service identity that "
          "signed the snapshot");
      }
      LOG_DEBUG_FMT("Previous service identity matches snapshot signer");
    }
  }

  // Verifies a snapshot receipt under the service identity which the
  // endorsements reach back to at snapshot_seqno, starting from trust_anchor
  static void verify_snapshot_receipt_signature(
    std::span<const uint8_t> receipt,
    std::span<const uint8_t> merkle_root,
    const ccf::crypto::Pem& trust_anchor,
    const std::vector<CollectedCoseEndorsement>& endorsements,
    ccf::kv::Version snapshot_seqno,
    IdentityType identity_type)
  {
    const auto key = ccf::crypto::public_key_der_from_cert(
      ccf::crypto::cert_pem_to_der(trust_anchor));
    const auto snapshot_signer_key =
      validate_snapshot_endorsement_chain(endorsements, key, snapshot_seqno);

    const auto verifier =
      ccf::crypto::make_cose_verifier_from_key(snapshot_signer_key);
    if (!verifier->verify_detached(receipt, merkle_root))
    {
      throw std::logic_error(std::format(
        "{} snapshot receipt signature verification failed under the "
        "join response's trusted snapshot service identity",
        identity_type));
    }
  }

  static void verify_snapshot(
    const SnapshotSegments& segments,
    const SnapshotVerificationInfo& verification_info,
    ccf::kv::Version snapshot_seqno)
  {
    const auto receipts = decode_snapshot_receipts(segments.receipt);
    verify_snapshot_digest(segments.header_and_body, receipts.claims_digest);
    verify_snapshot_receipt_signature(
      receipts.classical_receipt,
      receipts.merkle_root,
      verification_info.trust_anchor,
      verification_info.endorsements,
      snapshot_seqno,
      IdentityType::CLASSICAL);

    if (!receipts.pq_receipt.has_value())
    {
      if (verification_info.pq_trust_anchor.has_value())
      {
        // The receipts are not signed as a whole, so the PQ one can be removed
        throw std::logic_error(std::format(
          "Snapshot at {} has no PQ receipt, but was written by a service "
          "with a PQ identity",
          snapshot_seqno));
      }
      return;
    }
    if (!verification_info.pq_trust_anchor.has_value())
    {
      LOG_INFO_FMT(
        "No trusted PQ service identity for the snapshot at {}: its PQ "
        "receipt signature is not verified",
        snapshot_seqno);
      return;
    }
    verify_snapshot_receipt_signature(
      receipts.pq_receipt.value(),
      receipts.merkle_root,
      verification_info.pq_trust_anchor.value(),
      verification_info.pq_endorsements,
      snapshot_seqno,
      IdentityType::PQ);
  }

  static void deserialise_snapshot(
    const std::shared_ptr<ccf::kv::Store>& store,
    const SnapshotSegments& segments,
    ccf::kv::ConsensusHookPtrs& hooks,
    std::vector<ccf::kv::Version>* view_history = nullptr,
    bool public_only = false)
  {
    const auto* data = segments.header_and_body.data();
    const auto size = segments.header_and_body.size();

    // Log full size as this snapshot appears in file, but after that ignore the
    // receipt segment
    LOG_INFO_FMT(
      "Deserialising snapshot (size: {}, public only: {})",
      size + segments.receipt.size(),
      public_only);

    auto rc =
      store->deserialise_snapshot(data, size, hooks, view_history, public_only);
    if (rc != ccf::kv::ApplyResult::PASS)
    {
      throw std::logic_error(
        std::format("Failed to apply snapshot: {}", std::to_underlying(rc)));
    }

    LOG_INFO_FMT(
      "Snapshot successfully deserialised at seqno {}",
      store->current_version());
  };

  static void deserialise_snapshot(
    const std::shared_ptr<ccf::kv::Store>& store,
    const std::vector<uint8_t>& snapshot,
    ccf::kv::ConsensusHookPtrs& hooks,
    std::vector<ccf::kv::Version>* view_history = nullptr,
    bool public_only = false)
  {
    const auto segments = separate_segments(snapshot);
    deserialise_snapshot(store, segments, hooks, view_history, public_only);
  }

  // As deserialise_snapshot() with public_only, also returning the public maps
  // captured from it, so that the private domain can later be deserialised
  // without a second copy of the public state (see
  // deserialise_snapshot_in_place()).
  static ccf::kv::Store::SnapshotPublicMaps
  deserialise_public_snapshot_capturing(
    const std::shared_ptr<ccf::kv::Store>& store,
    const SnapshotSegments& segments,
    ccf::kv::ConsensusHookPtrs& hooks,
    std::vector<ccf::kv::Version>* view_history)
  {
    const auto* data = segments.header_and_body.data();
    const auto size = segments.header_and_body.size();

    LOG_INFO_FMT(
      "Deserialising snapshot (size: {}, public only: true, capturing public "
      "maps)",
      size + segments.receipt.size());

    std::optional<ccf::kv::Store::SnapshotPublicMaps> captured;
    auto rc = store->deserialise_public_snapshot_capturing(
      data, size, hooks, view_history, captured);
    if (rc != ccf::kv::ApplyResult::PASS || !captured.has_value())
    {
      throw std::logic_error(
        std::format("Failed to apply snapshot: {}", std::to_underlying(rc)));
    }

    LOG_INFO_FMT(
      "Snapshot successfully deserialised at seqno {}",
      store->current_version());
    return std::move(captured.value());
  }

  // As deserialise_snapshot(), for all domains, but decrypts the private
  // domain in place in snapshot, whose contents are unspecified afterwards. If
  // public_maps is set, it must have been captured from this snapshot by
  // deserialise_public_snapshot_capturing(), and its states are installed
  // rather than deserialised again.
  static void deserialise_snapshot_in_place(
    const std::shared_ptr<ccf::kv::Store>& store,
    std::vector<uint8_t>& snapshot,
    ccf::kv::ConsensusHookPtrs& hooks,
    std::vector<ccf::kv::Version>* view_history = nullptr,
    const ccf::kv::Store::SnapshotPublicMaps* public_maps = nullptr)
  {
    const auto segments = separate_segments(snapshot);
    // segments views snapshot, so this is the same range, writable
    const auto header_and_body = std::span<uint8_t>(snapshot).subspan(
      static_cast<size_t>(segments.header_and_body.data() - snapshot.data()),
      segments.header_and_body.size());

    LOG_INFO_FMT(
      "Deserialising snapshot (size: {}, public only: false, in place, "
      "reusing captured public maps: {})",
      snapshot.size(),
      public_maps != nullptr);

    auto rc = store->deserialise_snapshot_in_place(
      header_and_body, hooks, view_history, public_maps);
    if (rc != ccf::kv::ApplyResult::PASS)
    {
      throw std::logic_error(
        std::format("Failed to apply snapshot: {}", std::to_underlying(rc)));
    }

    LOG_INFO_FMT(
      "Snapshot successfully deserialised at seqno {}",
      store->current_version());
  }

  // Builds the COSE receipts of a snapshot evidence transaction, one per
  // signature, from the Merkle proof of the evidence transaction in the signed
  // tree
  static SnapshotReceipts build_receipts(
    const CoseSignatureMap& cose_sigs,
    const std::vector<uint8_t>& tree,
    ccf::kv::Version seqno,
    const ccf::crypto::Sha256Hash& write_set_digest,
    const std::string& commit_evidence,
    const ccf::crypto::Sha256Hash& claims_digest)
  {
    if (!cose_sigs.contains(IdentityType::CLASSICAL))
    {
      throw std::logic_error(
        "No CLASSICAL COSE signature available for snapshot receipt");
    }

    ccf::MerkleTreeHistory history(tree);
    auto proof = history.get_proof(seqno);
    const auto merkle_proof = encode_merkle_proof(
      write_set_digest, commit_evidence, claims_digest, *proof.get_path());

    SnapshotReceipts receipts;
    for (const auto& [identity_type, cose_signature] : cose_sigs)
    {
      ccf::cose::edit::desc::Value desc{
        .position =
          ccf::cose::edit::pos::AtKey{
            ccf::cose::header::iana::INCLUSION_PROOFS},
        .key = ccf::cose::header::iana::VDP,
        .value = merkle_proof};
      receipts.emplace(
        identity_type,
        ccf::cose::edit::set_unprotected_header(cose_signature, desc));
    }
    return receipts;
  }

  static std::vector<uint8_t> build_and_serialise_receipts(
    const CoseSignatureMap& cose_sigs,
    const std::vector<uint8_t>& tree,
    ccf::kv::Version seqno,
    const ccf::crypto::Sha256Hash& write_set_digest,
    const std::string& commit_evidence,
    const ccf::crypto::Sha256Hash& claims_digest)
  {
    return serialise_snapshot_receipts(build_receipts(
      cose_sigs,
      tree,
      seqno,
      write_set_digest,
      commit_evidence,
      claims_digest));
  }
}
