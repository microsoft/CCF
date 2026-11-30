// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/openssl/openssl_wrappers.h"
#include "ccf/ds/hex.h"
#include "ccf/ds/json.h"
#include "ccf/ds/locking.h"
#include "ccf/ds/nonstd.h"
#include "ccf/service/tables/jwt.h"
#include "ds/files.h"
#include "http/http_builder.h"
#include "http_client/curl.h"
#include "node/retry_on_compacted_version_conflict.h"
#include "node/rpc/http_rpc_context.h"
#include "node/rpc/node_frontend.h"
#include "node/rpc/rpc_map.h"
#include "tasks/basic_task.h"
#include "tasks/task_system.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <curl/curl.h>
#include <filesystem>
#include <format>
#include <map>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

namespace ccf
{
  namespace jwt_trust_store_detail
  {
    static constexpr uintmax_t max_ca_file_size = 16ULL * 1024ULL * 1024ULL;

    // Parses OpenSSL hashed CA-directory filenames matching "<8-lower-hex>.<n>"
    // (as produced by `openssl rehash` and probed by X509_LOOKUP_hash_dir).
    inline std::optional<std::pair<unsigned long, unsigned int>>
    parse_hashed_ca_filename(std::string_view name)
    {
      constexpr size_t hash_hex_len = 8;
      if (name.size() < hash_hex_len + 2 || name[hash_hex_len] != '.')
      {
        return std::nullopt;
      }

      for (size_t i = 0; i < hash_hex_len; ++i)
      {
        const char c = name[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
        {
          return std::nullopt;
        }
      }

      const auto suffix = name.substr(hash_hex_len + 1);
      if (suffix.empty() || (suffix.size() > 1 && suffix[0] == '0'))
      {
        return std::nullopt;
      }

      unsigned long subject_hash = 0;
      const auto hash_res = std::from_chars(
        name.data(), name.data() + hash_hex_len, subject_hash, 16);
      if (
        hash_res.ec != std::errc{} ||
        hash_res.ptr != name.data() + hash_hex_len)
      {
        return std::nullopt;
      }

      unsigned int index = 0;
      const auto idx_res = std::from_chars(
        suffix.data(), suffix.data() + suffix.size(), index, 10);
      if (
        idx_res.ec != std::errc{} ||
        idx_res.ptr != suffix.data() + suffix.size())
      {
        return std::nullopt;
      }

      return std::pair{subject_hash, index};
    }

    inline void index_pem_file(
      const std::filesystem::path& path,
      std::map<std::string, std::string>& certs_by_fingerprint,
      std::optional<unsigned long> expected_subject_hash = std::nullopt)
    {
      std::error_code ec;
      const auto file_size = std::filesystem::file_size(path, ec);
      if (ec || file_size == 0 || file_size > max_ca_file_size)
      {
        return;
      }

      const auto contents = files::slurp(path.string(), true);
      if (contents.empty())
      {
        return;
      }

      try
      {
        ccf::crypto::OpenSSL::Unique_BIO bio(contents.data(), contents.size());
        while (true)
        {
          ERR_clear_error();
          X509* raw_cert =
            PEM_read_bio_X509_AUX(bio, nullptr, nullptr, nullptr);
          if (raw_cert == nullptr)
          {
            const auto err = ERR_peek_last_error();
            if (
              ERR_GET_LIB(err) == ERR_LIB_PEM &&
              ERR_GET_REASON(err) == PEM_R_NO_START_LINE)
            {
              ERR_clear_error();
              break;
            }
            LOG_INFO_FMT(
              "JWT key auto-refresh: Failed to parse certificate in trust "
              "store '{}': {}",
              path.string(),
              ccf::crypto::OpenSSL::first_error());
            break;
          }

          ccf::crypto::OpenSSL::Unique_X509 cert(raw_cert, true);
          if (expected_subject_hash.has_value())
          {
            int ok = 0;
            const auto* subject = X509_get_subject_name(cert);
            const auto subject_hash = subject != nullptr ?
              X509_NAME_hash_ex(subject, nullptr, nullptr, &ok) :
              0UL;
            if (ok != 1 || subject_hash != *expected_subject_hash)
            {
              continue;
            }
          }

          std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
          unsigned int digest_len = 0;
          ccf::crypto::OpenSSL::CHECK1(
            X509_digest(cert, EVP_sha256(), digest.data(), &digest_len));
          const auto fingerprint = ccf::ds::to_hex(
            std::span<const uint8_t>(digest.data(), digest_len));

          // Preserve OpenSSL auxiliary trust/reject attributes if present.
          ccf::crypto::OpenSSL::Unique_BIO out_bio;
          ccf::crypto::OpenSSL::CHECK1(PEM_write_bio_X509_AUX(out_bio, cert));
          BUF_MEM* bptr = nullptr;
          ccf::crypto::OpenSSL::CHECKPOSITIVE(BIO_get_mem_ptr(out_bio, &bptr));
          ccf::crypto::OpenSSL::CHECKNULL(bptr);
          if (bptr->data != nullptr && bptr->length > 0)
          {
            certs_by_fingerprint.try_emplace(
              fingerprint, bptr->data, bptr->length);
          }
        }
      }
      catch (const std::exception& e)
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: Failed to index trust store '{}': {}",
          path.string(),
          e.what());
      }
    }

    inline void index_hashed_ca_dir(
      const std::filesystem::path& dir,
      std::map<std::string, std::string>& certs_by_fingerprint)
    {
      std::error_code ec;
      if (!std::filesystem::is_directory(dir, ec) || ec)
      {
        return;
      }

      std::map<unsigned long, std::map<unsigned int, std::filesystem::path>>
        hashed_entries;
      auto it = std::filesystem::directory_iterator(dir, ec);
      if (ec)
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: Failed to open trust store directory '{}': {}",
          dir.string(),
          ec.message());
        return;
      }

      const std::filesystem::directory_iterator end;
      while (!ec && it != end)
      {
        std::error_code entry_ec;
        if (it->is_regular_file(entry_ec) && !entry_ec)
        {
          const auto filename = it->path().filename().string();
          if (const auto parsed = parse_hashed_ca_filename(filename);
              parsed.has_value())
          {
            hashed_entries[parsed->first].emplace(parsed->second, it->path());
          }
        }
        it.increment(ec);
      }

      if (ec)
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: Error scanning trust store directory '{}': {}",
          dir.string(),
          ec.message());
      }

      // Mirror OpenSSL X509_LOOKUP_hash_dir lookup: for each subject hash,
      // only consecutive indices starting from .0 are reachable.
      for (const auto& [subject_hash, files_by_index] : hashed_entries)
      {
        for (unsigned int idx = 0;; ++idx)
        {
          const auto file_it = files_by_index.find(idx);
          if (file_it == files_by_index.end())
          {
            break;
          }
          index_pem_file(file_it->second, certs_by_fingerprint, subject_hash);
        }
      }
    }

    inline std::map<std::string, std::string> load_system_trust_store_index()
    {
      std::map<std::string, std::string> certs_by_fingerprint;
      const auto locations =
        ccf::http_client::UniqueCURL::system_trust_store_locations();

      if (locations.ca_file.has_value())
      {
        index_pem_file(*locations.ca_file, certs_by_fingerprint);
      }

      if (locations.ca_dir.has_value())
      {
        const std::string_view dir_list(*locations.ca_dir);
        size_t start = 0;
        while (start <= dir_list.size())
        {
          const auto sep = dir_list.find(':', start);
          const auto segment = sep == std::string_view::npos ?
            dir_list.substr(start) :
            dir_list.substr(start, sep - start);
          if (!segment.empty())
          {
            index_hashed_ca_dir(
              std::filesystem::path(segment), certs_by_fingerprint);
          }
          if (sep == std::string_view::npos)
          {
            break;
          }
          start = sep + 1;
        }
      }

      return certs_by_fingerprint;
    }
  }

  class JwtKeyAutoRefresh
    : public std::enable_shared_from_this<JwtKeyAutoRefresh>
  {
  private:
    size_t refresh_interval_s;
    NetworkState& network;
    std::shared_ptr<ccf::kv::Consensus> consensus;
    std::shared_ptr<ccf::RPCMap> rpc_map;
    ccf::crypto::ECKeyPairPtr node_sign_kp;
    ccf::crypto::Pem node_cert;
    std::atomic_size_t attempts;
    std::atomic_bool stopped;
    size_t max_response_size;
    std::map<std::string, std::string> trust_store_certs;

    ccf::tasks::Task periodic_refresh_task;

    struct RetryState
    {
      size_t delay_s;
      // Identifies the scheduled callback, not the issuer. Cancellation cannot
      // stop a callback that has already started, so it must also check this
      // ID.
      size_t generation = 0;
      ccf::tasks::Task task = nullptr;
    };

    ccf::ds::Mutex retry_states_lock;
    std::map<JwtIssuer, RetryState> retry_states
      CCF_GUARDED_BY(retry_states_lock);
    // Never reuse an ID, even after an issuer's retry state is erased.
    size_t next_retry_generation CCF_GUARDED_BY(retry_states_lock) = 0;

    static constexpr size_t initial_retry_delay_s = 5;
    static constexpr long request_connection_timeout_s = 5;
    static constexpr long request_response_timeout_s = 5;

    bool should_begin_retry(const JwtIssuer& issuer, size_t generation)
    {
      ccf::ds::MutexGuard guard(retry_states_lock);
      const auto it = retry_states.find(issuer);
      if (
        it == retry_states.end() || it->second.generation != generation ||
        it->second.task == nullptr)
      {
        return false;
      }

      // Consume this callback's slot so a failed refresh can schedule the next
      // retry, retaining the increased delay.
      it->second.task = nullptr;
      return true;
    }

    void cancel_retry(const JwtIssuer& issuer)
    {
      ccf::ds::MutexGuard guard(retry_states_lock);
      const auto it = retry_states.find(issuer);
      if (it == retry_states.end())
      {
        return;
      }

      if (it->second.task != nullptr)
      {
        it->second.task->cancel_task();
      }
      retry_states.erase(it);
    }

    void cancel_retries()
    {
      ccf::ds::MutexGuard guard(retry_states_lock);
      for (auto& retry_state_entry : retry_states)
      {
        auto& retry_state = retry_state_entry.second;
        if (retry_state.task != nullptr)
        {
          retry_state.task->cancel_task();
        }
      }
      retry_states.clear();
    }

    void schedule_retry(const JwtIssuer& issuer)
    {
      ccf::tasks::Task retry_task;
      size_t delay_s = 0;
      {
        ccf::ds::MutexGuard guard(retry_states_lock);
        // Keep this check under the lock: otherwise stop() could clear retries
        // between the check and insertion, leaving a new retry after shutdown.
        if (stopped.load())
        {
          return;
        }

        const auto initial_delay_s =
          std::min(initial_retry_delay_s, refresh_interval_s);
        const auto it =
          retry_states
            .try_emplace(issuer, RetryState{initial_delay_s, 0, nullptr})
            .first;
        auto& retry_state = it->second;
        if (retry_state.task != nullptr && !retry_state.task->is_cancelled())
        {
          return;
        }

        delay_s = retry_state.delay_s;
        const auto generation = ++next_retry_generation;
        retry_state.generation = generation;
        const auto self = weak_from_this();
        retry_task = ccf::tasks::make_basic_task([self, issuer, generation]() {
          const auto self_sp = self.lock();
          if (
            self_sp == nullptr || self_sp->stopped.load() ||
            !self_sp->should_begin_retry(issuer, generation))
          {
            return;
          }

          if (!self_sp->consensus->can_replicate())
          {
            LOG_DEBUG_FMT(
              "JWT key auto-refresh retry: Node is not primary, skipping");
            self_sp->cancel_retry(issuer);
            return;
          }

          self_sp->refresh_jwt_keys(issuer);
        });
        retry_state.task = retry_task;

        if (retry_state.delay_s < refresh_interval_s)
        {
          retry_state.delay_s =
            std::min(retry_state.delay_s * 2, refresh_interval_s);
        }
      }

      LOG_DEBUG_FMT(
        "JWT key auto-refresh: Scheduling retry for issuer '{}' in {}s",
        issuer,
        delay_s);
      ccf::tasks::add_delayed_task(retry_task, std::chrono::seconds(delay_s));
    }

    std::optional<std::string> resolve_ca_bundle(
      const JwtIssuer& issuer,
      const JwtIssuerMetadata& metadata,
      bool& failed) const
    {
      failed = false;
      if (!metadata.ca_cert_fingerprints.has_value())
      {
        return std::nullopt;
      }

      if (metadata.ca_cert_fingerprints->empty())
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: ca_cert_fingerprints for issuer '{}' is "
          "empty; refusing refresh",
          issuer);
        failed = true;
        return std::nullopt;
      }

      std::string bundle;
      for (auto fingerprint : *metadata.ca_cert_fingerprints)
      {
        ccf::nonstd::to_lower(fingerprint);
        const auto it = trust_store_certs.find(fingerprint);
        if (it != trust_store_certs.end())
        {
          if (!bundle.empty() && bundle.back() != '\n')
          {
            bundle.push_back('\n');
          }
          bundle.append(it->second);
        }
        else
        {
          LOG_DEBUG_FMT(
            "JWT key auto-refresh: Configured root fingerprint '{}' for "
            "issuer '{}' was not found in the node's trust store",
            fingerprint,
            issuer);
        }
      }

      if (bundle.empty())
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: None of the configured ca_cert_fingerprints "
          "for issuer '{}' were found in the node's trust store. Check the "
          "system trust store, SSL_CERT_FILE, or SSL_CERT_DIR.",
          issuer);
        failed = true;
        return std::nullopt;
      }

      return bundle;
    }

  protected:
    // Issues an outbound HTTPS GET. Virtual so that unit tests can substitute
    // the transport, without a live libcurl/libuv context.
    virtual void send_curl_get(
      const std::string& url,
      const std::optional<std::string>& ca_bundle_pem,
      ccf::http_client::CurlRequest::ResponseCallback callback)
    {
      ccf::http_client::UniqueCURL curl_handle;
      curl_handle.set_opt(CURLOPT_HTTPGET, 1L);
      curl_handle.set_opt(CURLOPT_CONNECTTIMEOUT, request_connection_timeout_s);
      curl_handle.set_opt(CURLOPT_TIMEOUT, request_response_timeout_s);
      // 1L enables peer certificate verification. See libcurl docs:
      // https://curl.se/libcurl/c/CURLOPT_SSL_VERIFYPEER.html
      curl_handle.set_opt(CURLOPT_SSL_VERIFYPEER, 1L);
      // 2L requires the certificate name to match the requested host.
      // See libcurl docs:
      // https://curl.se/libcurl/c/CURLOPT_SSL_VERIFYHOST.html
      curl_handle.set_opt(CURLOPT_SSL_VERIFYHOST, 2L);
      curl_handle.set_opt(CURLOPT_PROTOCOLS_STR, "https");
      if (ca_bundle_pem.has_value())
      {
        curl_handle.set_blob_opt(
          CURLOPT_CAINFO_BLOB,
          reinterpret_cast<const uint8_t*>(ca_bundle_pem->data()),
          ca_bundle_pem->size());
        curl_handle.set_opt(CURLOPT_CAPATH, nullptr);
      }
      else
      {
        curl_handle.use_system_trust_store();
      }

      ccf::http_client::UniqueSlist headers;

      auto request = std::make_unique<ccf::http_client::CurlRequest>(
        std::move(curl_handle),
        HTTP_GET,
        url,
        std::move(headers),
        nullptr,
        std::make_unique<ccf::http_client::ResponseBody>(max_response_size),
        std::move(callback));

      ccf::http_client::CurlmLibuvContextSingleton::get_instance()
        ->attach_request(std::move(request));
    }

  public:
    JwtKeyAutoRefresh(
      size_t refresh_interval_s,
      NetworkState& network,
      const std::shared_ptr<ccf::kv::Consensus>& consensus,
      const std::shared_ptr<ccf::RPCMap>& rpc_map,
      ccf::crypto::ECKeyPairPtr node_sign_kp,
      ccf::crypto::Pem node_cert,
      size_t max_response_size,
      std::optional<std::map<std::string, std::string>> trust_store_certs_ =
        std::nullopt) :
      refresh_interval_s(refresh_interval_s),
      network(network),
      consensus(consensus),
      rpc_map(rpc_map),
      node_sign_kp(std::move(node_sign_kp)),
      node_cert(std::move(node_cert)),
      attempts(0),
      stopped(false),
      max_response_size(max_response_size),
      trust_store_certs(
        trust_store_certs_.has_value() ?
          std::move(*trust_store_certs_) :
          jwt_trust_store_detail::load_system_trust_store_index())
    {}

    virtual ~JwtKeyAutoRefresh()
    {
      stop();
    }

    void start()
    {
      stopped.store(false);
      LOG_DEBUG_FMT("JWT key initial auto-refresh");
      const auto self = weak_from_this();
      periodic_refresh_task = ccf::tasks::make_basic_task([self]() {
        const auto self_sp = self.lock();
        if (self_sp == nullptr || self_sp->stopped.load())
        {
          return;
        }

        if (!self_sp->consensus->can_replicate())
        {
          LOG_DEBUG_FMT("JWT key auto-refresh: Node is not primary, skipping");
        }
        else
        {
          self_sp->refresh_jwt_keys();
        }

        LOG_DEBUG_FMT(
          "JWT key auto-refresh: Scheduling in {}s",
          self_sp->refresh_interval_s);
      });

      const std::chrono::seconds period(refresh_interval_s);
      ccf::tasks::add_periodic_task(periodic_refresh_task, period, period);
    }

    void stop()
    {
      stopped.store(true);
      if (periodic_refresh_task != nullptr)
      {
        periodic_refresh_task->cancel_task();
      }
      cancel_retries();
    }

    void schedule_once()
    {
      LOG_DEBUG_FMT("JWT key one-off refresh: Scheduling without delay");
      const auto self = weak_from_this();
      ccf::tasks::add_task(ccf::tasks::make_basic_task([self]() {
        const auto self_sp = self.lock();
        if (self_sp == nullptr || self_sp->stopped.load())
        {
          return;
        }

        if (!self_sp->consensus->can_replicate())
        {
          LOG_DEBUG_FMT(
            "JWT key one-off refresh: Node is not primary, skipping");
        }
        else
        {
          self_sp->refresh_jwt_keys();
        }
      }));
    }

    template <typename T>
    bool send_refresh_jwt_keys(T msg)
    {
      ::http::Request request(std::format(
        "/{}/{}",
        ccf::get_actor_prefix(ccf::ActorsType::nodes),
        "jwt_keys/refresh"));
      request.set_header(
        http::headers::CONTENT_TYPE, http::headervalues::contenttype::JSON);

      auto body = nlohmann::json(msg).dump();
      request.set_body(body);

      auto packed = request.build_request();

      auto node_session = std::make_shared<ccf::SessionContext>(
        ccf::InvalidSessionId, node_cert.raw());
      auto ctx = ccf::make_rpc_context(node_session, packed);

      std::shared_ptr<ccf::RpcHandler> search =
        ::http::fetch_rpc_handler(ctx, this->rpc_map);

      search->process(ctx);
      return ::http::status_success(
        static_cast<ccf::http_status>(ctx->get_response_status()));
    }

    void send_refresh_jwt_keys_error(const JwtIssuer& issuer)
    {
      // A message that the endpoint fails to parse, leading to 500.
      // This is done purely for exposing errors as endpoint metrics.
      auto msg = false;
      send_refresh_jwt_keys(msg);
      schedule_retry(issuer);
    }

    void handle_jwt_jwks_response(
      const std::string& issuer,
      const std::optional<std::string>& issuer_constraint,
      const std::optional<std::vector<std::string>>& ca_cert_fingerprints,
      ccf::http_status status,
      std::vector<uint8_t>&& data)
    {
      if (status != HTTP_STATUS_OK)
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: Error while requesting JWKS: {} {}{}",
          std::to_underlying(status),
          ccf::http_status_str(status),
          data.empty() ?
            "" :
            std::format("  '{}'", std::string(data.begin(), data.end())));
        send_refresh_jwt_keys_error(issuer);
        return;
      }

      LOG_DEBUG_FMT(
        "JWT key auto-refresh: Received JWKS for issuer '{}'", issuer);

      JsonWebKeySet jwks;
      try
      {
        jwks = ccf::parse_json_safe(data).get<JsonWebKeySet>();
      }
      catch (const std::exception& e)
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: Cannot parse JWKS for issuer '{}': {}",
          issuer,
          e.what());
        send_refresh_jwt_keys_error(issuer);
        return;
      }

      // For each key we leave the specified issuer constraint or set a common
      // one otherwise (if present).
      if (issuer_constraint.has_value())
      {
        for (auto& key : jwks.keys)
        {
          if (!key.issuer.has_value())
          {
            key.issuer = issuer_constraint;
          }
        }
      }

      // call internal endpoint to update keys
      auto msg = SetJwtPublicSigningKeys{issuer, jwks, ca_cert_fingerprints};

      if (send_refresh_jwt_keys(msg))
      {
        cancel_retry(issuer);
      }
      else
      {
        schedule_retry(issuer);
      }
    }

    void handle_jwt_metadata_response(
      const std::string& issuer,
      const std::optional<std::string>& ca_bundle_pem,
      const std::optional<std::vector<std::string>>& ca_cert_fingerprints,
      ccf::http_status status,
      std::vector<uint8_t>&& data)
    {
      if (status != HTTP_STATUS_OK)
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: Error while requesting OpenID metadata: {} "
          "{}{}",
          std::to_underlying(status),
          ccf::http_status_str(status),
          data.empty() ?
            "" :
            std::format("  '{}'", std::string(data.begin(), data.end())));
        send_refresh_jwt_keys_error(issuer);
        return;
      }

      LOG_DEBUG_FMT(
        "JWT key auto-refresh: Received OpenID metadata for issuer '{}'",
        issuer);

      std::string jwks_url_str;
      nlohmann::json metadata;
      std::optional<std::string> issuer_constraint{std::nullopt};
      try
      {
        metadata = ccf::parse_json_safe(data);
        jwks_url_str = metadata.at("jwks_uri").get<std::string>();
        const auto constraint = metadata.find("issuer");
        if (constraint != metadata.end())
        {
          issuer_constraint = constraint->get<std::string>();
        }
      }
      catch (const std::exception& e)
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: Cannot parse OpenID metadata for issuer '{}': "
          "{}",
          issuer,
          e.what());
        send_refresh_jwt_keys_error(issuer);
        return;
      }
      // Validate jwks_uri before handing it to libcurl; the parsed result is
      // not used directly since the full URL string is passed to curl. The
      // JWKS host/port may differ from the issuer authority; OIDC Discovery
      // requires HTTPS here, but does not require matching authorities.
      ::http::URL jwks_url;
      try
      {
        jwks_url = ::http::parse_url_full(jwks_url_str);
      }
      catch (const std::invalid_argument& e)
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: Cannot parse jwks_uri for issuer '{}': {} "
          "({})",
          issuer,
          jwks_url_str,
          e.what());
        send_refresh_jwt_keys_error(issuer);
        return;
      }

      ccf::nonstd::to_lower(jwks_url.scheme);
      if (jwks_url.scheme != "https")
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: jwks_uri for issuer '{}' must use https: {}",
          issuer,
          jwks_url_str);
        send_refresh_jwt_keys_error(issuer);
        return;
      }

      LOG_DEBUG_FMT(
        "JWT key auto-refresh: Requesting JWKS at {}", jwks_url_str);

      const auto self = weak_from_this();
      auto response_callback =
        [self, issuer, issuer_constraint, ca_cert_fingerprints](
          std::unique_ptr<ccf::http_client::CurlRequest>&& request,
          CURLcode curl_response,
          long status_code) {
          auto http_status = static_cast<ccf::http_status>(status_code);
          auto response_body_sp = std::make_shared<std::vector<uint8_t>>(
            request->get_response_body() != nullptr ?
              std::move(request->get_response_body()->buffer) :
              std::vector<uint8_t>{});
          ccf::tasks::add_task(
            ccf::tasks::make_basic_task([self,
                                         issuer,
                                         issuer_constraint,
                                         ca_cert_fingerprints,
                                         curl_response,
                                         http_status,
                                         response_body_sp]() {
              const auto self_sp = self.lock();
              if (self_sp == nullptr || self_sp->stopped.load())
              {
                return;
              }

              if (curl_response != CURLE_OK)
              {
                LOG_INFO_FMT(
                  "JWT key auto-refresh: Failed to fetch JWKS for issuer '{}': "
                  "{} ({})",
                  issuer,
                  curl_easy_strerror(curl_response),
                  std::to_underlying(curl_response));
                self_sp->send_refresh_jwt_keys_error(issuer);
                return;
              }
              self_sp->handle_jwt_jwks_response(
                issuer,
                issuer_constraint,
                ca_cert_fingerprints,
                http_status,
                std::move(*response_body_sp));
            }));
        };

      send_curl_get(jwks_url_str, ca_bundle_pem, std::move(response_callback));
    }

    void refresh_issuer_jwt_keys(
      const JwtIssuer& issuer, const JwtIssuerMetadata& metadata)
    {
      if (!metadata.auto_refresh)
      {
        LOG_DEBUG_FMT(
          "JWT key auto-refresh: Skipping issuer '{}', auto-refresh is "
          "disabled",
          issuer);
        cancel_retry(issuer);
        return;
      }

      // Increment attempts, only when auto-refresh is enabled.
      attempts++;

      LOG_DEBUG_FMT(
        "JWT key auto-refresh: Refreshing keys for issuer '{}'", issuer);

      bool ca_bundle_failed = false;
      auto ca_bundle_pem =
        resolve_ca_bundle(issuer, metadata, ca_bundle_failed);
      if (ca_bundle_failed)
      {
        send_refresh_jwt_keys_error(issuer);
        return;
      }

      const auto ca_cert_fingerprints = metadata.ca_cert_fingerprints;
      auto metadata_url = issuer + "/.well-known/openid-configuration";

      LOG_DEBUG_FMT(
        "JWT key auto-refresh: Requesting OpenID metadata at {}", metadata_url);

      const auto self = weak_from_this();
      auto response_callback =
        [self, issuer, ca_bundle_pem, ca_cert_fingerprints](
          std::unique_ptr<ccf::http_client::CurlRequest>&& request,
          CURLcode curl_response,
          long status_code) {
          auto http_status = static_cast<ccf::http_status>(status_code);
          auto response_body_sp = std::make_shared<std::vector<uint8_t>>(
            request->get_response_body() != nullptr ?
              std::move(request->get_response_body()->buffer) :
              std::vector<uint8_t>{});
          ccf::tasks::add_task(
            ccf::tasks::make_basic_task([self,
                                         issuer,
                                         ca_bundle_pem,
                                         ca_cert_fingerprints,
                                         curl_response,
                                         http_status,
                                         response_body_sp]() {
              const auto self_sp = self.lock();
              if (self_sp == nullptr || self_sp->stopped.load())
              {
                return;
              }

              if (curl_response != CURLE_OK)
              {
                LOG_INFO_FMT(
                  "JWT key auto-refresh: Failed to fetch OpenID metadata for "
                  "issuer '{}': {} ({})",
                  issuer,
                  curl_easy_strerror(curl_response),
                  std::to_underlying(curl_response));
                self_sp->send_refresh_jwt_keys_error(issuer);
                return;
              }
              self_sp->handle_jwt_metadata_response(
                issuer,
                ca_bundle_pem,
                ca_cert_fingerprints,
                http_status,
                std::move(*response_body_sp));
            }));
        };

      send_curl_get(metadata_url, ca_bundle_pem, std::move(response_callback));
    }

    void refresh_jwt_keys()
    {
      if (stopped.load())
      {
        return;
      }

      std::unique_ptr<ccf::kv::ReadOnlyTx> tx;
      ccf::JwtIssuers::ReadOnlyHandle* jwt_issuers = nullptr;
      if (!ccf::retry_on_compacted_version_conflict(
            "JWT key auto-refresh: Issuer lookup", [&] {
              tx = network.tables->create_read_only_tx_ptr();
              jwt_issuers = tx->ro(network.jwt_issuers);
            }))
      {
        LOG_FAIL_FMT(
          "JWT key auto-refresh: Could not read issuers after repeated "
          "compaction conflicts, skipping refresh");
        return;
      }

      jwt_issuers->foreach(
        [this](const JwtIssuer& issuer, const JwtIssuerMetadata& metadata) {
          if (stopped.load())
          {
            return false;
          }

          refresh_issuer_jwt_keys(issuer, metadata);
          return true;
        });
    }

    void refresh_jwt_keys(const JwtIssuer& issuer)
    {
      if (stopped.load())
      {
        return;
      }

      std::optional<JwtIssuerMetadata> metadata;
      if (!ccf::retry_on_compacted_version_conflict(
            std::format("JWT key auto-refresh: Lookup of issuer '{}'", issuer),
            [&] {
              auto tx = network.tables->create_read_only_tx();
              metadata = tx.ro(network.jwt_issuers)->get(issuer);
            }))
      {
        LOG_FAIL_FMT(
          "JWT key auto-refresh: Could not read issuer '{}' after repeated "
          "compaction conflicts, scheduling retry",
          issuer);
        schedule_retry(issuer);
        return;
      }

      if (!metadata.has_value())
      {
        LOG_DEBUG_FMT(
          "JWT key auto-refresh: Issuer '{}' is no longer registered, "
          "abandoning retries",
          issuer);
        cancel_retry(issuer);
        return;
      }

      refresh_issuer_jwt_keys(issuer, metadata.value());
    }

    // Returns a copy of the current attempts
    [[nodiscard]] size_t get_attempts() const
    {
      return attempts.load();
    }
  };
}
