/*
 * Copyright (C) Max Dymond, <cmeister2@gmail.com>, et al.
 *
 * SPDX-License-Identifier: curl
 */

#include "proto_fuzzer/mock_server.h"

#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "generated/api/api_traits.h"
#include "generated/deep_http/deep_http_traits.h"
#include "generated/fast_http/fast_http_traits.h"
#include "generated/fast_https/fast_https_traits.h"
#include "generated/h2_proxy/h2_proxy_traits.h"
#include "proto_fuzzer/allocation_fault_injection.h"
#include "proto_fuzzer/api_lifecycle.h"
#if defined(PROTO_FUZZER_API_COVERAGE_PROBES)
#include "proto_fuzzer/api_coverage_probes.h"
#endif
#include "proto_fuzzer/curl_global_lifecycle.h"
#include "proto_fuzzer/curl_raii.h"
#include "proto_fuzzer/ftp_mock_server.h"
#include "proto_fuzzer/happy_eyeballs_mock_server.h"
#include "proto_fuzzer/ipfs_url.h"
#include "proto_fuzzer/option_apply.h"
#include "proto_fuzzer/pop3_mock_server.h"
#include "proto_fuzzer/request_data.h"
#include "proto_fuzzer/scenario_limits.h"
#include "proto_fuzzer/target_policy.h"
#include "proto_fuzzer/telnet_mock_server.h"
#include "proto_fuzzer/transfer_session.h"
#include "proto_fuzzer/websocket_mock_server.h"
#include "proto_fuzzer/ws_frame.h"
#include "test_assertions.h"
#include "tests/projected_scenario_loader.h"

#if defined(PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
#include <openssl/ech.h>
#include <openssl/ssl.h>

#include "proto_fuzzer/doh_https_rr_mock_server.h"
#include "proto_fuzzer/h2_proxy_mock_server.h"
#include "proto_fuzzer/tls_mock_server.h"
#include "proto_fuzzer/tls_session_replay.h"
#include "proto_fuzzer/tls_test_credentials.h"
#include "proto_fuzzer/tls_websocket_mock_server.h"
#endif

namespace {

using curl::fuzzer::proto::Scenario;
using test_support::Expect;

size_t CollectResponse(char *contents, size_t size, size_t nmemb,
                       void *userdata) {
  const size_t bytes = size * nmemb;
  static_cast<std::string *>(userdata)->append(contents, bytes);
  return bytes;
}

/// Expose only the protected socket callback for deterministic unit tests. The
/// production path reaches exactly the same method through curl's trampoline.
class TestMockServer : public proto_fuzzer::MockServer {
public:
  using proto_fuzzer::MockServer::GetSocketSetupDisposition;
  using proto_fuzzer::MockServer::HandleOpenSocket;
  using proto_fuzzer::MockServer::MockServer;
};

#if defined(PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
/// Force the local resolver endpoint's first setup step to fail so the test
/// can prove the carrier never enters libcurl's native resolver fallback.
class FailingDohHttpsRrMockServer final
    : public proto_fuzzer::DohHttpsRrMockServer {
public:
  using proto_fuzzer::DohHttpsRrMockServer::DohHttpsRrMockServer;

protected:
  bool StartListener() override { return false; }
};
#endif

/// Retain curl's verbose trace text so a focused test can prove which ALPN
/// source drove the HTTPS-connect filter.
struct TraceCapture {
  std::string text;
};

/// Retain the textual request buffer handed to curl's connection-filter stack.
/// In forward-proxy mode this is the absolute-form input cf-h2-proxy parses
/// before emitting HTTP/2 pseudo-headers.
struct OutgoingHeaderCapture {
  std::string bytes;
};

/// Debug callback that appends every informational trace record.
int CaptureTrace(CURL * /*handle*/, curl_infotype type, char *data,
                 std::size_t size, void *userdata) {
  if (type == CURLINFO_TEXT && data != nullptr && size != 0) {
    static_cast<TraceCapture *>(userdata)->text.append(data, size);
  }
  return 0;
}

int CaptureOutgoingHeaders(CURL * /*handle*/, curl_infotype type, char *data,
                           std::size_t size, void *userdata) {
  if (type == CURLINFO_HEADER_OUT && data != nullptr && size != 0) {
    static_cast<OutgoingHeaderCapture *>(userdata)->bytes.append(data, size);
  }
  return 0;
}

/// Capture ordinary request bytes to verify retained options across reuse.
class RequestCapturingConnection final : public proto_fuzzer::MockConnection {
public:
  explicit RequestCapturingConnection(std::string *request)
      : request_(request) {}

  std::size_t DrainIncoming() override {
    const std::size_t previous_size = request_->size();
    ReadAvailable(request_);
    return request_->size() - previous_size;
  }

private:
  std::string *request_;
};

/// Substitute the request-retaining connection without changing MockServer's
/// response scripting or multi-perform behavior.
class RequestCapturingServer final : public proto_fuzzer::MockServer {
public:
  ~RequestCapturingServer() override { ResetConnections(); }

  const std::string &request() const { return request_; }

protected:
  std::unique_ptr<proto_fuzzer::MockConnection> CreateConnection() override {
    return std::make_unique<RequestCapturingConnection>(&request_);
  }

private:
  std::string request_;
};

void TestHttpUploadTrailerSeedWritesFinalChunk() {
  const std::string path = std::string(PROTO_FUZZER_SCENARIO_DIR) +
                           "/http/http_upload_trailers_valid.textproto";
  std::ifstream input(path);
  Expect(input.is_open(), "could not read the HTTP trailer seed");
  const std::string text((std::istreambuf_iterator<char>(input)),
                         std::istreambuf_iterator<char>());
  Scenario scenario;
  Expect(test_support::ParseAndLowerProjectedScenario<
             proto_fuzzer::generated::DeepHttpTraits>(text, &scenario),
         "could not parse the HTTP trailer seed");
  proto_fuzzer::NormalizeScenarioForTarget(
      &scenario, proto_fuzzer::generated::DeepHttpTraits::kProfile,
      &proto_fuzzer::generated::DeepHttpTraits::PruneConditionalEligibility);
  Expect(scenario.has_http_upload_trailers(),
         "deep HTTP projection removed request trailers");

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "HTTP trailer test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  const std::string url = "http://" + scenario.host_path();
  Expect(curl_easy_setopt(easy, CURLOPT_URL, url.c_str()) == CURLE_OK,
         "HTTP trailer test could not set its URL");
  Expect(proto_fuzzer::ApplyScenarioOptions(easy, scenario) == 1,
         "HTTP trailer seed did not apply its upload option");

  RequestCapturingServer server;
  server.Install(easy);
  CURLcode result = CURLE_FAILED_INIT;
  {
    proto_fuzzer::ScenarioRequestData request_data(easy, scenario);
    Expect(request_data.http_upload_trailer_callback_installed(),
           "HTTP trailer seed did not install its callback");
    result = server.DriveScenario(easy, scenario);
    Expect(request_data.http_upload_trailer_state().callback_count() == 1,
           "HTTP trailer seed did not invoke its callback exactly once");
  }

  Expect(result == CURLE_OK,
         "HTTP trailer seed did not complete its local transfer");
  Expect(server.request().find("Transfer-Encoding: chunked\r\n") !=
             std::string::npos,
         "HTTP trailer seed did not select chunked request framing");
  Expect(server.request().find("0\r\nX-Fuzz-Trailer: complete\r\n"
                               "X-Fuzz-Sequence: second\r\n\r\n") !=
             std::string::npos,
         "HTTP trailer seed did not serialize its final trailer block");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

/// Retain one parser-fault outcome and the allocation counters observed at the
/// adjacent checkpoint and Location header callbacks.
struct ParserFaultRun {
  /// Transfer result, or CURLE_OUT_OF_MEMORY when easy initialization fails.
  CURLcode result = CURLE_OK;
  /// Allocation statistics after handle and peer cleanup, before plan reset.
  proto_fuzzer::allocation_fault_injection::Statistics statistics;
  /// Allocation attempts when the checkpoint callback ran; zero if absent.
  std::uint64_t checkpoint_attempts = 0;
  /// Allocation attempts when the Location callback ran; zero if absent.
  std::uint64_t location_attempts = 0;
  /// Whether the checkpoint header reached the application callback.
  bool checkpoint_seen = false;
  /// Whether the Location header reached the application callback.
  bool location_seen = false;
};

/// Snapshot allocation attempts at the two headers bracketing Location parsing.
/// @param contents Header bytes supplied by curl.
/// @param size Size of each supplied element.
/// @param nmemb Number of supplied elements.
/// @param userdata Pointer to the ParserFaultRun receiving callback
/// observations.
/// @return size * nmemb, consuming every supplied byte without aborting
/// delivery.
size_t ObserveParserHeaders(char *contents, size_t size, size_t nmemb,
                            void *userdata) {
  const size_t bytes = size * nmemb;
  auto *run = static_cast<ParserFaultRun *>(userdata);
  const std::string_view header(contents, bytes);
  if (header.rfind("X-Fault-Checkpoint:", 0) == 0) {
    run->checkpoint_seen = true;
    run->checkpoint_attempts =
        proto_fuzzer::allocation_fault_injection::GetStatistics()
            .allocation_attempts;
  } else if (header.rfind("Location:", 0) == 0) {
    run->location_seen = true;
    run->location_attempts =
        proto_fuzzer::allocation_fault_injection::GetStatistics()
            .allocation_attempts;
  }
  return bytes;
}

/// Drive a fixed, bounded local HTTP response with one allocation fault armed
/// from easy initialization through handle and peer cleanup. Capture the final
/// statistics before resetting the plan for the next run.
/// @param ordinal One-based allocation attempt selected for failure.
/// @return Transfer outcome, header callback observations, and final
/// statistics.
ParserFaultRun DriveParserFaultScenario(std::uint32_t ordinal) {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("127.0.0.1/parser");
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 200 OK\r\n"
      "X-Fault-Checkpoint: ready\r\n"
      "Location: /next\r\n"
      "Content-Length: 0\r\n\r\n");

  ParserFaultRun run;
  proto_fuzzer::allocation_fault_injection::Configure(&ordinal, 1);
  proto_fuzzer::allocation_fault_injection::Arm();
  proto_fuzzer::CurlSlistPtr connect_to;
  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  if (easy != nullptr) {
    connect_to = proto_fuzzer::ApplyBaselineOptions(
        easy.get(), curl::fuzzer::proto::SCHEME_HTTP);
    (void)curl_easy_setopt(easy.get(), CURLOPT_URL, "http://127.0.0.1/parser");
    (void)curl_easy_setopt(easy.get(), CURLOPT_HEADERFUNCTION,
                           &ObserveParserHeaders);
    (void)curl_easy_setopt(easy.get(), CURLOPT_HEADERDATA, &run);

    proto_fuzzer::MockServer server;
    server.SetScripts(scenario);
    server.Install(easy.get());
    run.result = curl_easy_perform(easy.get());
    easy.reset();
    connect_to.reset();
  } else {
    run.result = CURLE_OUT_OF_MEMORY;
  }
  run.statistics = proto_fuzzer::allocation_fault_injection::GetStatistics();
  proto_fuzzer::allocation_fault_injection::Reset();
  return run;
}

/// Search the small allocation interval between two adjacent application
/// header callbacks. This derives the ordinal from the current build and
/// proves that an injected failure reaches HTTP header parsing without pinning
/// a build-sensitive absolute count.
void TestAllocationFailureReachesHttpParser() {
  const auto observed = DriveParserFaultScenario(static_cast<std::uint32_t>(
      proto_fuzzer::scenario_limits::kMaxAllocationOrdinal));
  Expect(observed.result == CURLE_OK && observed.checkpoint_seen &&
             observed.location_seen &&
             observed.statistics.injected_failures == 0 &&
             observed.statistics.armed,
         "HTTP parser allocation observation did not complete cleanly");
  Expect(observed.checkpoint_attempts > 0 &&
             observed.location_attempts > observed.checkpoint_attempts &&
             observed.location_attempts <=
                 observed.statistics.allocation_attempts &&
             observed.checkpoint_attempts <
                 proto_fuzzer::scenario_limits::kMaxAllocationOrdinal,
         "HTTP parser checkpoint was outside the allocation ordinal range");

  bool parser_failure_found = false;
  for (std::uint64_t candidate = observed.checkpoint_attempts + 1;
       candidate <= observed.location_attempts; ++candidate) {
    const auto failed =
        DriveParserFaultScenario(static_cast<std::uint32_t>(candidate));
    if (failed.checkpoint_seen &&
        failed.checkpoint_attempts == observed.checkpoint_attempts &&
        !failed.location_seen && failed.result == CURLE_OUT_OF_MEMORY &&
        failed.statistics.injected_failures == 1 && failed.statistics.armed) {
      parser_failure_found = true;
      break;
    }
  }
  Expect(parser_failure_found,
         "no selected allocation failed inside HTTP Location parsing");
}

void TestPop3StartTlsArmsAdjacentFilterFailure() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_POP3);
  scenario.set_host_path("pop3.test/1");
  scenario.set_pop3_starttls_filter_allocation_failure(true);
  auto *username = scenario.add_options();
  username->set_option_id(curl::fuzzer::proto::CURLOPT_USERNAME);
  username->set_string_value("fuzz");
  auto *password = scenario.add_options();
  password->set_option_id(curl::fuzzer::proto::CURLOPT_PASSWORD);
  password->set_string_value("secret");
  auto *connection = scenario.mutable_connection();
  connection->set_initial_response("+OK pop3.test ready\r\n");
  connection->add_on_readable("+OK capabilities\r\nSTLS\r\nUSER\r\n.\r\n");
  connection->add_on_readable("+OK begin TLS\r\n");

  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr, "POP3 STLS test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to(proto_fuzzer::ApplyBaselineOptions(
      easy.get(), curl::fuzzer::proto::SCHEME_POP3));
  Expect(connect_to != nullptr, "POP3 STLS baseline lost CONNECT_TO state");
  (void)curl_easy_setopt(easy.get(), CURLOPT_URL, "pop3://pop3.test/1");
  (void)curl_easy_setopt(easy.get(), CURLOPT_USE_SSL,
                         static_cast<long>(CURLUSESSL_ALL));
  (void)proto_fuzzer::ApplyScenarioOptions(easy.get(), scenario);

  proto_fuzzer::Pop3MockServer server;
  server.Install(easy.get());
  const CURLcode result = server.DriveScenario(easy.get(), scenario);
  const auto statistics =
      proto_fuzzer::allocation_fault_injection::GetStatistics();
  proto_fuzzer::allocation_fault_injection::Reset();

  Expect(result == CURLE_OUT_OF_MEMORY,
         "POP3 STLS filter allocation failure did not reach curl");
  Expect(server.control_transcript() == "CAPA\r\nSTLS\r\n",
         "POP3 STLS semantic failure occurred outside the intended boundary");
  Expect(statistics.configured_failures == 1 &&
             statistics.injected_failures == 1 &&
             statistics.allocation_attempts >= 1,
         "POP3 STLS semantic arm did not reject exactly one allocation");

  easy.reset();
  connect_to.reset();
}

void TestFtpAuthTlsArmsAdjacentFilterFailure() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_FTP);
  scenario.set_host_path("ftp.test/explicit-tls");
  scenario.set_ftp_auth_tls_filter_allocation_failure(true);
  auto *connection = scenario.mutable_connection();
  connection->set_initial_response("220 ready\r\n");
  connection->add_on_readable("234 begin TLS\r\n");

  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr,
         "FTP AUTH TLS test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to(proto_fuzzer::ApplyBaselineOptions(
      easy.get(), curl::fuzzer::proto::SCHEME_FTP));
  Expect(connect_to != nullptr, "FTP AUTH TLS baseline lost CONNECT_TO state");
  (void)curl_easy_setopt(easy.get(), CURLOPT_URL,
                         "ftp://ftp.test/explicit-tls");
  (void)curl_easy_setopt(easy.get(), CURLOPT_USE_SSL,
                         static_cast<long>(CURLUSESSL_ALL));
  (void)proto_fuzzer::ApplyScenarioOptions(easy.get(), scenario);

  proto_fuzzer::FtpMockServer server;
  server.Install(easy.get());
  const CURLcode result = server.DriveScenario(easy.get(), scenario);
  const auto statistics =
      proto_fuzzer::allocation_fault_injection::GetStatistics();
  proto_fuzzer::allocation_fault_injection::Reset();

  Expect(result == CURLE_USE_SSL_FAILED,
         "FTP AUTH TLS filter allocation failure did not reach curl");
  Expect(
      server.control_transcript() == "AUTH SSL\r\n",
      "FTP AUTH TLS semantic failure occurred outside the intended boundary");
  Expect(statistics.configured_failures == 1 &&
             statistics.injected_failures == 1 &&
             statistics.allocation_attempts >= 1,
         "FTP AUTH TLS semantic arm did not reject exactly one allocation");

  easy.reset();
  connect_to.reset();
}

/// Keep COPYPOSTFIELDS ownership setup outside the allocation-failure plan.
/// The deferred failures must remain available to later target allocations,
/// while mutating the protobuf proves curl retained an independent copy.
void TestCopyPostFieldsSuppressesAllocationFailures() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("copy.test/suppressed");
  scenario.mutable_connection()->add_on_readable(
      "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");

  auto *borrowed = scenario.add_options();
  borrowed->set_option_id(curl::fuzzer::proto::CURLOPT_POSTFIELDS);
  borrowed->set_string_value("");
  auto *copied = scenario.add_options();
  copied->set_option_id(curl::fuzzer::proto::CURLOPT_COPYPOSTFIELDS);
  const std::string expected_body = "copy survives failures";
  copied->set_string_value(expected_body);

  proto_fuzzer::CurlSlistPtr connect_to;
  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr,
         "COPYPOSTFIELDS suppression test could not allocate easy");
  connect_to =
      proto_fuzzer::ApplyBaselineOptions(easy.get(), scenario.scheme());
  (void)curl_easy_setopt(easy.get(), CURLOPT_URL,
                         "http://copy.test/suppressed");

  RequestCapturingServer server;
  server.Install(easy.get());
  Expect(proto_fuzzer::ApplySetOption(easy.get(), *borrowed) == CURLE_OK,
         "COPYPOSTFIELDS suppression test could not install its borrowed body");

  std::array<std::uint32_t,
             proto_fuzzer::scenario_limits::kMaxAllocationFailures>
      failures{};
  for (std::size_t index = 0; index < failures.size(); ++index) {
    failures[index] = static_cast<std::uint32_t>(index + 1);
  }
  proto_fuzzer::allocation_fault_injection::Configure(failures.data(),
                                                      failures.size());
  proto_fuzzer::allocation_fault_injection::Arm();
  const CURLcode copy_result =
      proto_fuzzer::ApplySetOption(easy.get(), *copied);
  const auto statistics =
      proto_fuzzer::allocation_fault_injection::GetStatistics();

  Expect(copy_result == CURLE_OK && statistics.armed &&
             statistics.configured_failures == failures.size() &&
             statistics.injected_failures == 0 &&
             statistics.allocation_attempts == 0,
         "COPYPOSTFIELDS consumed a suppressed allocation failure");

  std::array<void *, proto_fuzzer::scenario_limits::kMaxAllocationFailures + 1>
      deferred_allocations{};
  bool deferred_plan_preserved = true;
  for (std::size_t index = 0; index < deferred_allocations.size(); ++index) {
    deferred_allocations[index] =
        proto_fuzzer::allocation_fault_injection::internal::Malloc(8);
    deferred_plan_preserved =
        deferred_plan_preserved &&
        ((deferred_allocations[index] == nullptr) == (index < failures.size()));
  }
  const auto resumed_statistics =
      proto_fuzzer::allocation_fault_injection::GetStatistics();
  proto_fuzzer::allocation_fault_injection::Reset();
  for (void *allocation : deferred_allocations) {
    proto_fuzzer::allocation_fault_injection::internal::Free(allocation);
  }
  Expect(deferred_plan_preserved &&
             resumed_statistics.allocation_attempts ==
                 deferred_allocations.size() &&
             resumed_statistics.injected_failures == failures.size(),
         "COPYPOSTFIELDS suppression did not preserve the pending failures");

  for (char &byte : *copied->mutable_string_value()) {
    byte = 'x';
  }
  Expect(server.DriveScenario(easy.get(), scenario) == CURLE_OK,
         "COPYPOSTFIELDS suppression test did not complete its request");
  const std::string &request = server.request();
  Expect(request.size() >= expected_body.size() &&
             request.compare(request.size() - expected_body.size(),
                             expected_body.size(), expected_body) == 0,
         "COPYPOSTFIELDS suppression test lost the copied request body");

  // OPENSOCKET userdata borrows the peer, so clean easy while it is live.
  easy.reset();
}

void TestRequestHeadersDetachBeforeHandleReuse() {
  Scenario original;
  original.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  original.add_request_headers("X-Previous-Request: stale");

  proto_fuzzer::CurlSlistPtr connect_to;
  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr, "handle-reuse test could not allocate easy");
  connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy.get(), curl::fuzzer::proto::SCHEME_HTTP);
  (void)curl_easy_setopt(easy.get(), CURLOPT_URL, "http://reuse.test/fresh");
  {
    proto_fuzzer::ScenarioRequestData request_data(easy.get(), original);
    Expect(request_data.stats().request_headers == 1,
           "handle-reuse test did not install its original header");
  }

  Scenario fresh;
  fresh.mutable_connection()->add_on_readable(
      "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
  RequestCapturingServer server;
  server.Install(easy.get());
  Expect(server.DriveScenario(easy.get(), fresh) == CURLE_OK,
         "reused easy did not complete its fresh request");
  Expect(server.request().find("GET /fresh ") != std::string::npos,
         "handle-reuse test did not capture the fresh request");
  Expect(server.request().find("X-Previous-Request:") == std::string::npos,
         "destroyed request-data owner left its headers on the easy handle");
  // OPENSOCKET userdata also borrows the peer, so clean easy while it is live.
  easy.reset();
}

void TestStreamSocketDispositionIsExplicit() {
  TestMockServer server;
  Expect(
      server.GetSocketSetupDisposition(CURL_SOCKET_BAD, CURLSOCKTYPE_IPCXN) ==
          proto_fuzzer::SocketSetupDisposition::kAlreadyConnected,
      "stream mock did not mark its socketpair already connected");
  Expect(
      server.GetSocketSetupDisposition(CURL_SOCKET_BAD, CURLSOCKTYPE_ACCEPT) ==
          proto_fuzzer::SocketSetupDisposition::kNeedsSetup,
      "accepted socket skipped curl's ordinary setup");
}

/// Read a fully half-closed scripted response. Every test script either has no
/// chunks or explicitly delivers its final chunk before calling this helper,
/// so a blocking read is deterministic and avoids polling in the test itself.
std::string ReadResponse(curl_socket_t fd) {
  std::string response;
  char buffer[128];
  while (true) {
    const ssize_t count = ::read(fd, buffer, sizeof(buffer));
    if (count <= 0) {
      break;
    }
    response.append(buffer, static_cast<std::size_t>(count));
  }
  return response;
}

/// Count the negotiation bytes waiting immediately before TELNET returns an
/// upload callback result. This mirrors the production pre-read drain while
/// letting the amplification test prove that curl produced the large replies
/// it was designed to exercise.
struct TelnetDrainCounter {
  proto_fuzzer::TelnetMockServer *server;
  std::size_t bytes = 0;
};

void CountTelnetDrain(void *userdata) {
  auto *counter = static_cast<TelnetDrainCounter *>(userdata);
  if (counter != nullptr && counter->server != nullptr &&
      counter->server->connection() != nullptr) {
    counter->bytes += counter->server->connection()->DrainIncoming();
  }
}

void TestFollowOnScriptsAndOldConnectionLifetime() {
  Scenario scenario;
  scenario.mutable_connection()->set_initial_response("first-");
  scenario.mutable_connection()->add_on_readable("tail");
  scenario.add_subsequent_connections()->set_initial_response("second");

  TestMockServer server;
  server.SetScripts(scenario);

  const curl_socket_t first = server.HandleOpenSocket();
  Expect(first != CURL_SOCKET_BAD, "primary scripted socket did not open");
  Expect(server.DeliverNextChunk(), "primary response chunk was not delivered");
  Expect(ReadResponse(first) == "first-tail",
         "primary socket received the wrong response script");

  const curl_socket_t second = server.HandleOpenSocket();
  Expect(second != CURL_SOCKET_BAD, "follow-on scripted socket did not open");
  Expect(ReadResponse(second) == "second",
         "follow-on socket received the wrong response script");

  // Opening `second` must not destroy the server half paired with `first`.
  // curl can finish or tear down an old request after its redirect target is
  // already active; an eager destruction would inject an artificial EPIPE.
  const char late_request_byte = 'x';
  Expect(::send(first, &late_request_byte, 1, MSG_NOSIGNAL) == 1,
         "opening a follow-on socket destroyed the previous peer");

  ::close(first);
  ::close(second);
}

void TestConnectionBudgetIncludesPrimarySocket() {
  Scenario scenario;
  scenario.mutable_connection()->set_initial_response("0");
  for (int i = 1; i <= 7; ++i) {
    scenario.add_subsequent_connections()->set_initial_response(
        std::to_string(i));
  }

  TestMockServer server;
  server.SetScripts(scenario);

  std::vector<curl_socket_t> sockets;
  for (int i = 0; i < 4; ++i) {
    const curl_socket_t fd = server.HandleOpenSocket();
    Expect(fd != CURL_SOCKET_BAD,
           "a socket inside the four-connection budget failed");
    Expect(ReadResponse(fd) == std::to_string(i),
           "connection budget changed script ordering");
    sockets.push_back(fd);
  }
  Expect(server.HandleOpenSocket() == CURL_SOCKET_BAD,
         "mock accepted a fifth socket beyond the runtime budget");

  for (curl_socket_t fd : sockets) {
    ::close(fd);
  }
}

void TestRawChunksPrecedeFramesWithinSharedBudget() {
  Scenario scenario;
  auto *connection = scenario.mutable_connection();
  connection->set_initial_response("initial-");

  std::string expected = "initial-";
  constexpr std::size_t kRawChunks =
      proto_fuzzer::scenario_limits::kMaxResponseChunks - 1;
  for (std::size_t i = 0; i < kRawChunks; ++i) {
    const std::string chunk = "raw" + std::to_string(i) + ";";
    connection->add_on_readable(chunk);
    expected += chunk;
  }

  auto *included_frame = connection->add_server_frames();
  included_frame->set_fin(true);
  included_frame->set_opcode(1);
  included_frame->set_payload("included");
  expected += proto_fuzzer::SerializeWebSocketFrame(*included_frame);

  // The raw chunks consume all but one slot, so this suffix frame must remain
  // invisible even though it is present in the compatibility input.
  auto *capped_frame = connection->add_server_frames();
  capped_frame->set_fin(true);
  capped_frame->set_opcode(2);
  capped_frame->set_payload("excluded");

  TestMockServer server;
  server.SetScripts(scenario);
  const curl_socket_t fd = server.HandleOpenSocket();
  Expect(fd != CURL_SOCKET_BAD, "mixed raw/frame scripted socket did not open");
  for (std::size_t i = 0; i < proto_fuzzer::scenario_limits::kMaxResponseChunks;
       ++i) {
    Expect(server.DeliverNextChunk(),
           "mixed raw/frame script ended before the shared chunk cap");
  }
  Expect(!server.DeliverNextChunk(),
         "mixed raw/frame script exceeded the shared chunk cap");
  Expect(ReadResponse(fd) == expected,
         "raw chunks did not precede the one retained structured frame");
  ::close(fd);
}

void TestEachBorrowedConnectionKeepsItsBackpressure() {
  Scenario scenario;
  scenario.mutable_connection()->mutable_backpressure()->set_drain_limit(2);
  scenario.add_subsequent_connections()
      ->mutable_backpressure()
      ->set_drain_limit(3);

  TestMockServer server;
  server.SetScripts(scenario);

  constexpr char kRequestBytes[] = "request";
  const curl_socket_t first = server.HandleOpenSocket();
  Expect(first != CURL_SOCKET_BAD, "primary pressure socket did not open");
  Expect(::send(first, kRequestBytes, sizeof(kRequestBytes), MSG_NOSIGNAL) ==
             static_cast<ssize_t>(sizeof(kRequestBytes)),
         "primary pressure socket did not accept request bytes");
  Expect(server.connection()->DrainIncoming() == 2,
         "primary script lost its per-connection drain limit");

  const curl_socket_t second = server.HandleOpenSocket();
  Expect(second != CURL_SOCKET_BAD, "follow-on pressure socket did not open");
  Expect(::send(second, kRequestBytes, sizeof(kRequestBytes), MSG_NOSIGNAL) ==
             static_cast<ssize_t>(sizeof(kRequestBytes)),
         "follow-on pressure socket did not accept request bytes");
  Expect(server.connection()->DrainIncoming() == 3,
         "follow-on script did not use its own drain limit");

  ::close(first);
  ::close(second);
}

void TestClosedPeerIsAnOrdinaryWriteFailure() {
  proto_fuzzer::MockConnection connection;
  Expect(connection.ok(), "socketpair for closed-peer test did not open");

  const curl_socket_t peer = connection.take_client_fd();
  Expect(peer != CURL_SOCKET_BAD, "closed-peer test did not obtain client fd");
  ::close(peer);

  const unsigned char byte = 'x';
  // This test process deliberately leaves SIGPIPE at its default disposition.
  // If WriteAll regresses to write(2), the test terminates before this
  // assertion instead of returning a normal socket failure.
  Expect(!connection.WriteAll(&byte, 1),
         "write unexpectedly succeeded after the peer was closed");
}

void TestManualWebSocketDriveUsesBoundedLastOption() {
  Scenario suffix;
  for (std::size_t i = 0; i < proto_fuzzer::scenario_limits::kMaxOptions; ++i) {
    auto *option = suffix.add_options();
    option->set_option_id(curl::fuzzer::proto::CURLOPT_HTTPGET);
    option->set_bool_value(true);
  }
  auto *ignored_manual = suffix.add_options();
  ignored_manual->set_option_id(curl::fuzzer::proto::CURLOPT_CONNECT_ONLY);
  ignored_manual->set_uint_value(2);
  Expect(!proto_fuzzer::ScenarioRequestsManualWsDrive(suffix),
         "option suffix enabled manual WebSocket delivery");

  Scenario overridden;
  auto *manual = overridden.add_options();
  manual->set_option_id(curl::fuzzer::proto::CURLOPT_CONNECT_ONLY);
  manual->set_uint_value(2);
  auto *ordinary = overridden.add_options();
  ordinary->set_option_id(curl::fuzzer::proto::CURLOPT_CONNECT_ONLY);
  ordinary->set_uint_value(0);
  Expect(!proto_fuzzer::ScenarioRequestsManualWsDrive(overridden),
         "earlier CONNECT_ONLY value overrode the final retained value");

  ordinary->set_uint_value(2);
  Expect(proto_fuzzer::ScenarioRequestsManualWsDrive(overridden),
         "final CONNECT_ONLY=2 did not enable manual WebSocket delivery");

  ordinary->set_uint_value(3);
  Expect(proto_fuzzer::ScenarioRequestsManualWsDrive(overridden),
         "rejected CONNECT_ONLY value replaced the last accepted setting");
}

void TestBrotliResponseExpandsAcrossWriteBufferBoundary() {
  // Keep this wire payload synchronized with http_brotli_decode.textproto.
  // Its unusually high expansion ratio lets a small seed exercise curl's
  // decoder loop after the fixed-size output buffer fills.
  constexpr char kCompressed[] =
      "\x1b\x7f\x40\x00\x64\xf1\x98\xcf\x28\x1a\xeb\xaf\xc7\x12\xac\x41"
      "\xab\x42\x62\x51\xf3\xc8\xea\xd9\x7b\x9f\xdc\x1b\x00\x48\x00";
  static_assert(sizeof(kCompressed) - 1 == 31,
                "Brotli payload and Content-Length must stay synchronized");

  Scenario scenario;
  scenario.mutable_connection()->set_initial_response(
      std::string("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                  "Content-Length: 31\r\nContent-Encoding: br\r\n\r\n") +
      std::string(kCompressed, sizeof(kCompressed) - 1));

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr, "Brotli test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://127.0.0.1/brotli");
  curl_easy_setopt(easy, CURLOPT_ACCEPT_ENCODING, "");

  std::string decoded;
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &CollectResponse);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &decoded);

  TestMockServer server;
  server.SetScripts(scenario);
  server.Install(easy);
  server.DriveScenario(easy, scenario);

  const std::string line =
      "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
      "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF\n";
  std::string expected;
  for (int i = 0; i < 128; ++i) {
    expected += line;
  }
  Expect(decoded == expected,
         "Brotli response did not decode across CURL_MAX_WRITE_SIZE");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

void TestH2cUpgradeTransitionsToHttp2() {
  const std::string path =
      std::string(PROTO_FUZZER_SCENARIO_DIR) + "/http/http2_upgrade.textproto";
  std::ifstream input(path);
  Expect(input.is_open(), "could not read the h2c upgrade seed");
  const std::string text((std::istreambuf_iterator<char>(input)),
                         std::istreambuf_iterator<char>());
  Scenario scenario;
  Expect(test_support::ParseAndLowerProjectedScenario<
             proto_fuzzer::generated::FastHttpTraits>(text, &scenario),
         "could not parse the h2c upgrade seed");
  const std::string response_script = scenario.connection().SerializeAsString();
  proto_fuzzer::NormalizeScenarioForTarget(
      &scenario, proto_fuzzer::generated::FastHttpTraits::kProfile,
      &proto_fuzzer::generated::FastHttpTraits::PruneConditionalEligibility);
  Expect(scenario.connection().SerializeAsString() == response_script,
         "fast HTTP policy changed the h2c response script");
  Expect(scenario.connection().on_readable_size() == 0,
         "h2c seed no longer preloads its complete response");

  RequestCapturingServer server;
  proto_fuzzer::CurlSlistPtr connect_to;
  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr, "h2c upgrade test could not allocate an easy handle");
  connect_to =
      proto_fuzzer::ApplyBaselineOptions(easy.get(), scenario.scheme());
  const std::string url = "http://" + scenario.host_path();
  Expect(curl_easy_setopt(easy.get(), CURLOPT_URL, url.c_str()) == CURLE_OK,
         "h2c upgrade test could not set its seed URL");

  server.Install(easy.get());
  Expect(proto_fuzzer::ApplyScenarioOptions(easy.get(), scenario) == 1,
         "h2c upgrade test did not apply its version option");
  Expect(server.DriveScenario(easy.get(), scenario) == CURLE_OK,
         "h2c upgrade did not complete");

  long http_version = CURL_HTTP_VERSION_NONE;
  long response_code = 0;
  Expect(curl_easy_getinfo(easy.get(), CURLINFO_HTTP_VERSION, &http_version) ==
                 CURLE_OK &&
             http_version == CURL_HTTP_VERSION_2_0,
         "h2c upgrade did not transition to HTTP/2");
  Expect(curl_easy_getinfo(easy.get(), CURLINFO_RESPONSE_CODE,
                           &response_code) == CURLE_OK &&
             response_code == 200,
         "h2c upgrade did not receive the HTTP/2 response");
  Expect(server.opened_connection_count() == 1,
         "h2c upgrade opened an unexpected connection");
  auto *connection = server.connection();
  Expect(connection != nullptr,
         "h2c upgrade did not retain its mock connection");
  (void)connection->DrainIncoming();
  Expect(server.request().find("Upgrade: h2c\r\n") != std::string::npos,
         "h2c upgrade request omitted the Upgrade header");
  Expect(server.request().find("HTTP2-Settings: ") != std::string::npos,
         "h2c upgrade request omitted HTTP2-Settings");
}

/// Result of replaying one checked-in HTTP seed through the production option
/// and request-data paths while retaining curl's complete wire transcript.
struct HttpSeedTranscript {
  CURLcode code = CURLE_FAILED_INIT;
  std::string request;
  std::size_t connection_count = 0;
  long response_code = 0;
};

HttpSeedTranscript CaptureHttpSeed(const char *name) {
  const std::string path =
      std::string(PROTO_FUZZER_SCENARIO_DIR) + "/http/" + name;
  std::ifstream input(path);
  Expect(input.is_open(), "could not read HTTP transcript seed");
  const std::string text((std::istreambuf_iterator<char>(input)),
                         std::istreambuf_iterator<char>());
  Scenario scenario;
  Expect(test_support::ParseAndLowerProjectedScenario<
             proto_fuzzer::generated::DeepHttpTraits>(text, &scenario),
         "could not parse HTTP transcript seed");
  proto_fuzzer::NormalizeScenarioForTarget(
      &scenario, proto_fuzzer::generated::DeepHttpTraits::kProfile,
      &proto_fuzzer::generated::DeepHttpTraits::PruneConditionalEligibility);

  proto_fuzzer::CurlSlistPtr connect_to;
  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr,
         "HTTP transcript test could not allocate an easy handle");
  connect_to =
      proto_fuzzer::ApplyBaselineOptions(easy.get(), scenario.scheme());
  const std::string url = "http://" + scenario.host_path();
  Expect(curl_easy_setopt(easy.get(), CURLOPT_URL, url.c_str()) == CURLE_OK,
         "HTTP transcript test could not set its seed URL");

  RequestCapturingServer server;
  server.Install(easy.get());
  Expect(proto_fuzzer::ApplyScenarioOptions(easy.get(), scenario) ==
             static_cast<std::size_t>(scenario.options_size()),
         "HTTP transcript test could not apply every seed option");

  HttpSeedTranscript result;
  {
    proto_fuzzer::ScenarioRequestData request_data(easy.get(), scenario);
    server.ConfigureRequestData(&request_data);
    result.code = server.DriveScenario(easy.get(), scenario);
  }
  result.request = server.request();
  result.connection_count = server.opened_connection_count();
  (void)curl_easy_getinfo(easy.get(), CURLINFO_RESPONSE_CODE,
                          &result.response_code);

  // OPENSOCKET userdata borrows the peer, so clean easy while it is live.
  easy.reset();
  return result;
}

void TestCallbackMimeSeedFailsSecondSameEasyRewind() {
  const std::string path = std::string(PROTO_FUZZER_SCENARIO_DIR) +
                           "/api/api_mime_callback_reuse.textproto";
  std::ifstream input(path);
  Expect(input.is_open(), "could not read callback MIME reuse seed");
  const std::string text((std::istreambuf_iterator<char>(input)),
                         std::istreambuf_iterator<char>());
  Scenario scenario;
  Expect(test_support::ParseAndLowerProjectedScenario<
             proto_fuzzer::generated::ApiTraits>(text, &scenario),
         "could not parse callback MIME reuse seed");
  proto_fuzzer::NormalizeScenarioForTarget(
      &scenario, proto_fuzzer::generated::ApiTraits::kProfile,
      &proto_fuzzer::generated::ApiTraits::PruneConditionalEligibility);
  Expect(scenario.has_api_plan() && scenario.api_plan().repeat_mime_post(),
         "API policy discarded callback MIME reuse");

  proto_fuzzer::CurlSlistPtr connect_to;
  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr,
         "callback MIME reuse test could not allocate an easy handle");
  connect_to =
      proto_fuzzer::ApplyBaselineOptions(easy.get(), scenario.scheme());
  const std::string url = "http://" + scenario.host_path();
  Expect(curl_easy_setopt(easy.get(), CURLOPT_URL, url.c_str()) == CURLE_OK,
         "callback MIME reuse test could not set its seed URL");

  RequestCapturingServer server;
  server.Install(easy.get());
  Expect(proto_fuzzer::ApplyScenarioOptions(easy.get(), scenario) ==
             static_cast<std::size_t>(scenario.options_size()),
         "callback MIME reuse test could not apply every seed option");

  {
    proto_fuzzer::ScenarioRequestData request_data(easy.get(), scenario);
    server.ConfigureRequestData(&request_data);
    Expect(
        request_data.stats().mime_callback_parts == 1,
        "callback MIME reuse seed did not install exactly one callback part");

    const CURLcode first = server.DriveScenario(easy.get(), scenario);
    const std::size_t first_connection_count = server.opened_connection_count();
    const std::string first_request = server.request();
    Expect(first == CURLE_OK && first_connection_count == 1,
           "callback MIME reuse seed did not complete its first POST");
    Expect(request_data.upload_state().offset() ==
               request_data.upload_state().data_size(),
           "callback MIME reuse seed did not consume its callback cursor");
    Expect(first_request.find("callback-mime-reuse-body") != std::string::npos,
           "callback MIME reuse seed did not capture its first body");

    const CURLcode second = server.DriveScenario(easy.get(), scenario);
    Expect(second == CURLE_SEND_FAIL_REWIND,
           "callback MIME reuse did not reject its non-rewindable second POST");
    Expect(request_data.upload_state().seek_calls() == 1,
           "callback MIME reuse did not issue exactly one rewind seek");
    Expect(server.opened_connection_count() == 1,
           "callback MIME rewind failure did not open one fresh transport");
    Expect(server.request() == first_request,
           "callback MIME rewind failure emitted a second request");
  }

  easy.reset();
  connect_to.reset();
}

void TestBearerChallengeSelectsAndRetriesAuthentication() {
  const HttpSeedTranscript result =
      CaptureHttpSeed("http_auth_bearer.textproto");
  Expect(result.code == CURLE_OK && result.response_code == 200 &&
             result.connection_count == 2,
         "Bearer challenge did not complete on one bounded retry");

  const std::size_t first_end = result.request.find("\r\n\r\n");
  Expect(first_end != std::string::npos,
         "Bearer transcript did not contain its first request");
  const std::string first = result.request.substr(0, first_end + 4);
  const std::string second = result.request.substr(first_end + 4);
  Expect(first.rfind("GET /bearer?scope=read HTTP/1.1\r\n", 0) == 0 &&
             first.find("Authorization:") == std::string::npos,
         "Bearer seed sent credentials before its 401 challenge");
  Expect(second.rfind("GET /bearer?scope=read HTTP/1.1\r\n", 0) == 0 &&
             second.find("Authorization: Bearer "
                         "eyJhbGciOiJIUzI1NiJ9.payload.signature\r\n") !=
                 std::string::npos,
         "Bearer retry did not send the selected token");
  const std::size_t second_end = second.find("\r\n\r\n");
  Expect(second_end != std::string::npos &&
             second.find("\r\n\r\n", second_end + 4) == std::string::npos,
         "Bearer seed emitted an unexpected third request");
}

void TestRedirectPrunesDeadReusableConnection() {
  const HttpSeedTranscript result =
      CaptureHttpSeed("http_redirect_reap_dead_connection.textproto");
  Expect(result.code == CURLE_OK && result.response_code == 200 &&
             result.connection_count == 2,
         "dead reusable connection was not replaced for the redirect");

  constexpr std::string_view kFirst = "GET /start HTTP/1.1\r\n";
  constexpr std::string_view kSecond = "GET /final HTTP/1.1\r\n";
  Expect(result.request.rfind(kFirst, 0) == 0,
         "dead-connection seed did not send its initial request");
  const std::size_t first_end = result.request.find("\r\n\r\n");
  Expect(first_end != std::string::npos,
         "dead-connection seed omitted the first request terminator");
  const std::size_t second_start = first_end + 4;
  Expect(result.request.find(kSecond, second_start) == second_start,
         "dead-connection redirect did not send its followed request");
  const std::size_t second_end = result.request.find("\r\n\r\n", second_start);
  Expect(second_end != std::string::npos &&
             result.request.find("\r\n\r\n", second_end + 4) ==
                 std::string::npos,
         "dead-connection seed emitted an unexpected third request");
}

void TestMimeRedirectRewindsCompletedBody() {
  const HttpSeedTranscript result =
      CaptureHttpSeed("http_mime_redirect_rewind.textproto");
  Expect(result.code == CURLE_OK && result.response_code == 200 &&
             result.connection_count == 2,
         "MIME redirect did not complete on one bounded retry");

  constexpr std::string_view kFirstRequestLine =
      "POST /redirect/source HTTP/1.1\r\n";
  constexpr std::string_view kSecondRequestLine =
      "POST /redirect/destination HTTP/1.1\r\n";
  const std::size_t first_start = result.request.find(kFirstRequestLine);
  Expect(first_start == 0, "MIME retry did not begin with its first POST");
  const std::size_t second_start = result.request.find(kSecondRequestLine);
  Expect(second_start != std::string::npos,
         "MIME retry did not emit its second POST");
  Expect(
      result.request.find("POST ", second_start + kSecondRequestLine.size()) ==
          std::string::npos,
      "MIME retry did not emit exactly two POST requests");

  const auto request_end = [&result](std::size_t start) {
    const std::size_t header_end = result.request.find("\r\n\r\n", start);
    const std::size_t length_start =
        result.request.find("Content-Length: ", start);
    Expect(header_end != std::string::npos &&
               length_start != std::string::npos && length_start < header_end,
           "MIME retry request omitted its content length");
    const std::size_t value_start = length_start + 16;
    const std::size_t value_end = result.request.find("\r\n", value_start);
    Expect(value_end != std::string::npos && value_end <= header_end,
           "MIME retry content length was not terminated");
    std::size_t length = 0;
    for (std::size_t index = value_start; index < value_end; ++index) {
      const char digit = result.request[index];
      Expect(digit >= '0' && digit <= '9',
             "MIME retry content length was not decimal");
      length = length * 10 + static_cast<std::size_t>(digit - '0');
    }
    return header_end + 4 + length;
  };

  const std::size_t first_end = request_end(first_start);
  const std::size_t second_end = request_end(second_start);
  Expect(first_end == second_start && second_end == result.request.size(),
         "MIME redirect completed before both request bodies were "
         "drained");

  const std::string first =
      result.request.substr(first_start, first_end - first_start);
  const std::string second = result.request.substr(second_start);
  Expect(first.find("mime-redirect-rewind-body") != std::string::npos &&
             second.find("mime-redirect-rewind-body") != std::string::npos,
         "MIME retry did not replay the in-memory part body");

  const std::size_t first_body = first.find("\r\n\r\n");
  const std::size_t second_body = second.find("\r\n\r\n");
  Expect(first_body != std::string::npos && second_body != std::string::npos &&
             first.substr(first_body + 4) == second.substr(second_body + 4),
         "MIME retry changed its multipart body while rewinding");
}

void TestAwsSigV4SeedsEmitVerifiedTranscripts() {
  const HttpSeedTranscript s3 =
      CaptureHttpSeed("http_auth_aws_sigv4.textproto");
  Expect(s3.code == CURLE_OK && s3.response_code == 200 &&
             s3.connection_count == 1,
         "S3 SigV4 seed did not complete exactly one request");
  Expect(s3.request.rfind(
             "POST /example-bucket/test%20file.txt?partNumber=1&uploadId="
             "example HTTP/1.1\r\n",
             0) == 0,
         "S3 SigV4 transcript changed its method, path, or query");
  Expect(s3.request.find(
             "x-amz-content-sha256: "
             "4e76d8fd3dc47c9e95fa0f34771810ed0428cc69d59da4507c10a1090b6cac51"
             "\r\n") != std::string::npos,
         "S3 SigV4 transcript did not hash its in-memory payload");
  Expect(s3.request.find(
             "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"
             "20130524/us-east-1/s3/aws4_request, SignedHeaders=host;"
             "x-amz-content-sha256;x-amz-date, Signature="
             "410465ed28d2eadba47170e25556c1a0f6121c9fba90c15450189a7db3664d17"
             "\r\n") != std::string::npos,
         "S3 SigV4 transcript did not contain the verified signature");
  Expect(s3.request.size() >= 12 && s3.request.compare(s3.request.size() - 12,
                                                       12, "fuzz-payload") == 0,
         "S3 SigV4 transcript did not send the signed payload");

  const HttpSeedTranscript service =
      CaptureHttpSeed("http_auth_aws_sigv4_service.textproto");
  Expect(service.code == CURLE_OK && service.response_code == 200 &&
             service.connection_count == 1,
         "generic SigV4 seed did not complete exactly one request");
  Expect(service.request.rfind("GET /prod/resource%20name?b=2&a=1 HTTP/1.1\r\n",
                               0) == 0,
         "generic SigV4 transcript changed its wire request target");
  Expect(service.request.find("x-amz-content-sha256:") == std::string::npos,
         "generic SigV4 transcript unexpectedly emitted the S3 hash header");
  Expect(service.request.find(
             "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/"
             "20130524/us-east-1/execute-api/aws4_request, "
             "SignedHeaders=host;x-amz-date, Signature="
             "8a29b887a9b8a2b8a39f177be34081e1ef6fe71926caad2386ef92dfc33d7c61"
             "\r\n") != std::string::npos,
         "generic SigV4 transcript did not contain the verified signature");

  const HttpSeedTranscript supplied =
      CaptureHttpSeed("http_auth_aws_sigv4_content_sha256.textproto");
  Expect(supplied.code == CURLE_OK && supplied.response_code == 200 &&
             supplied.connection_count == 1,
         "supplied-hash SigV4 seed did not complete exactly one request");
  Expect(supplied.request.rfind(
             "GET /example-bucket/supplied-hash HTTP/1.1\r\n", 0) == 0,
         "supplied-hash SigV4 transcript changed its request target");
  Expect(supplied.request.find(
             "X-Amz-Content-Sha256:   "
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
             "   \r\n") != std::string::npos,
         "supplied-hash SigV4 transcript changed the custom header");
  Expect(supplied.request.find(
             "SignedHeaders=host;x-amz-content-sha256;x-amz-date, "
             "Signature="
             "fb6226831986f5c5f3f3efd88373c5e5d134f28df60eaf3b889e7879517eaa66"
             "\r\n") != std::string::npos,
         "supplied-hash SigV4 transcript did not trim and sign the custom "
         "header");
}

#if defined(PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
/// Values retained from a completed TLS drive after its easy handle and peer
/// have been safely dismantled. Tests assert these public/client and
/// server-side views together so a successful HTTP body cannot mask the TLS
/// behavior the corresponding seed promises to cover.
struct TlsTransferResult {
  CURLcode code = CURLE_FAILED_INIT;
  std::string response;
  std::string trace;
  long verify_result = -1;
  int certificate_count = 0;
  std::vector<std::string> certificate_info;
  bool saw_live_tls_session = false;
  std::size_t exported_session_count = 0;
  std::size_t imported_session_count = 0;
  int negotiated_version = 0;
  std::size_t handshake_count = 0;
  std::size_t reused_session_count = 0;
  std::size_t write_retry_count = 0;
  curl_off_t early_data_sent = 0;
  int ech_status = -1;
  std::string ech_inner_name;
  std::string ech_outer_name;
};

// The fuzz targets use 200 ms for both the transfer and connection timeouts.
// TLS integration tests can perform several certificate checks, handshakes, or
// large encrypted writes under sanitizers; their drive-loop caps still apply.
constexpr long kTlsIntegrationTimeoutMs = 1000;

/// Add a typed option without spelling protobuf oneof plumbing in each TLS
/// regression. The runtime still consumes it through ApplySetOption.
void AddBoolOption(Scenario *scenario,
                   curl::fuzzer::proto::CurlOptionId option_id, bool value) {
  auto *option = scenario->add_options();
  option->set_option_id(option_id);
  option->set_bool_value(value);
}

void AddUintOption(Scenario *scenario,
                   curl::fuzzer::proto::CurlOptionId option_id,
                   std::uint64_t value) {
  auto *option = scenario->add_options();
  option->set_option_id(option_id);
  option->set_uint_value(value);
}

void AddStringOption(Scenario *scenario,
                     curl::fuzzer::proto::CurlOptionId option_id,
                     const std::string &value) {
  auto *option = scenario->add_options();
  option->set_option_id(option_id);
  option->set_string_value(value);
}

struct WssTransferResult {
  CURLcode code = CURLE_FAILED_INIT;
  long verify_result = -1;
  std::size_t handshake_count = 0;
  bool upgrade_sent = false;
  std::size_t remaining_chunks = 0;
  std::size_t manual_received_bytes = 0;
};

WssTransferResult DriveWssScenario(const Scenario &scenario) {
  WssTransferResult result;
  proto_fuzzer::TlsWebSocketMockServer server(scenario.tls_certificate_chain());
  proto_fuzzer::CurlSlistPtr connect_to;
  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr, "WSS test could not allocate an easy handle");
  connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy.get(), curl::fuzzer::proto::SCHEME_WSS);
  (void)curl_easy_setopt(easy.get(), CURLOPT_TIMEOUT_MS,
                         kTlsIntegrationTimeoutMs);
  (void)curl_easy_setopt(easy.get(), CURLOPT_CONNECTTIMEOUT_MS,
                         kTlsIntegrationTimeoutMs);
  const std::string url = "wss://" + scenario.host_path();
  Expect(curl_easy_setopt(easy.get(), CURLOPT_URL, url.c_str()) == CURLE_OK,
         "WSS test could not set its URL");

  server.Install(easy.get());
  (void)proto_fuzzer::ApplyScenarioOptions(easy.get(), scenario);
  result.code = server.DriveScenario(easy.get(), scenario);
  (void)curl_easy_getinfo(easy.get(), CURLINFO_SSL_VERIFYRESULT,
                          &result.verify_result);
  result.handshake_count = server.completed_handshake_count();
  result.upgrade_sent = server.handshake_sent();
  result.remaining_chunks = server.remaining_chunks();
  result.manual_received_bytes = server.manual_received_bytes();
  return result;
}

void TestTlsWebSocketCompletesStreamingExchange() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_WSS);
  scenario.set_host_path("tls.test/stream");
  auto *frame = scenario.mutable_connection()->add_server_frames();
  frame->set_fin(true);
  frame->set_opcode(1);
  frame->set_payload("secure-stream");

  const WssTransferResult result = DriveWssScenario(scenario);
  Expect(result.code == CURLE_OK,
         "streaming WSS transfer did not complete successfully");
  Expect(result.verify_result == 0,
         "WSS peer certificate did not verify against the in-memory CA");
  Expect(result.handshake_count == 1,
         "streaming WSS transfer did not complete exactly one TLS handshake");
  Expect(result.upgrade_sent,
         "WSS peer did not synthesize its Switching Protocols response");
  Expect(result.remaining_chunks == 0,
         "streaming WSS peer did not deliver its scripted frame");
}

void TestTlsWebSocketFlushesFinalManualFrame() {
  constexpr char kPayload[] = "secure-manual";
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_WSS);
  scenario.set_host_path("tls.test/manual");
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_CONNECT_ONLY, 2);
  auto *frame = scenario.mutable_connection()->add_server_frames();
  frame->set_fin(true);
  frame->set_opcode(1);
  frame->set_payload(kPayload);

  const WssTransferResult result = DriveWssScenario(scenario);
  Expect(result.code == CURLE_OK,
         "manual WSS connection did not complete its verified Upgrade");
  Expect(result.verify_result == 0 && result.handshake_count == 1 &&
             result.upgrade_sent,
         "manual WSS connection did not complete TLS and WebSocket setup");
  Expect(result.remaining_chunks == 0,
         "manual WSS peer did not consume its final scripted frame");
  Expect(result.manual_received_bytes == sizeof(kPayload) - 1,
         "curl_ws_recv did not receive the final TLS-carried frame payload");
}

/// Retain request bytes that the production mock normally discards while
/// making room for curl's next write. This test-only transport still uses the
/// same socketpair and drive loop as the fuzzer.
#ifdef CURL_FUZZER_HAS_HTTPSIG
/// Drive one signing algorithm through the same generated SetOption manifest,
/// request-header owner, and in-process HTTP peer used by deep fuzz inputs.
std::string CaptureHttpsigRequest(std::uint64_t algorithm,
                                  const std::string &key,
                                  const std::string &key_id,
                                  const std::string &components) {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("httpsig.test/signed?view=full");
  scenario.mutable_connection()->add_on_readable(
      "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
  scenario.add_request_headers("Date: Tue, 20 Apr 2021 02:07:55 GMT");
  scenario.add_request_headers("X-Fuzz-Meta: first");
  scenario.add_request_headers("X-Fuzz-Meta: second");
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_HTTPSIG_ALGORITHM,
                algorithm);
  AddStringOption(&scenario, curl::fuzzer::proto::CURLOPT_HTTPSIG_KEY, key);
  AddStringOption(&scenario, curl::fuzzer::proto::CURLOPT_HTTPSIG_KEYID,
                  key_id);
  if (!components.empty()) {
    AddStringOption(&scenario, curl::fuzzer::proto::CURLOPT_HTTPSIG_HEADERS,
                    components);
  }

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "HTTP Message Signature test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://httpsig.test/signed?view=full");

  RequestCapturingServer server;
  server.Install(easy);
  for (const auto &option : scenario.options()) {
    Expect(proto_fuzzer::ApplySetOption(easy, option) == CURLE_OK,
           "HTTP Message Signature option was rejected by curl");
  }
  {
    proto_fuzzer::ScenarioRequestData request_data(easy, scenario);
    server.ConfigureRequestData(&request_data);
    Expect(server.DriveScenario(easy, scenario) == CURLE_OK,
           "HTTP Message Signature transfer did not complete");
  }
  const std::string request = server.request();

  curl_easy_cleanup(easy);
  connect_to.reset();
  return request;
}

void TestHttpsigAlgorithmsEmitSignatureHeaders() {
  // curl's debug-time hook makes the structural header assertions stable
  // without baking a wall-clock-dependent timestamp into this regression.
  const char *const old_force_time = std::getenv("CURL_FORCETIME");
  const bool had_force_time = old_force_time != nullptr;
  const std::string saved_force_time = had_force_time ? old_force_time : "";
  const char *const old_created = std::getenv("CURL_HTTPSIG_CREATED");
  const bool had_created = old_created != nullptr;
  const std::string saved_created = had_created ? old_created : "";
  (void)setenv("CURL_FORCETIME", "1", 1);
  (void)setenv("CURL_HTTPSIG_CREATED", "1618884473", 1);

  const std::string ed25519_request = CaptureHttpsigRequest(
      1,
      "9f8362f87a484a954e6e740c5b4c0e84"
      "229139a20aa8ab56ff66586f6a7d29c5",
      "fuzz-ed25519", "date: method path authority query x-fuzz-meta:");
  Expect(ed25519_request.find(
             "Signature-Input: sig1=(\"date\" \"@method\" \"@path\" "
             "\"@authority\" \"@query\" \"x-fuzz-meta\");created=1618884473;"
             "keyid=\"fuzz-ed25519\";alg=\"ed25519\"\r\n") != std::string::npos,
         "Ed25519 signing did not emit its correlated Signature-Input");
  Expect(ed25519_request.find("Signature: sig1=:") != std::string::npos,
         "Ed25519 signing did not emit a Signature field");

  const std::string hmac_request = CaptureHttpsigRequest(
      2, "7365637265742d66757a7a2d6b6579", "fuzz-hmac-sha256", "");
  Expect(hmac_request.find(
             "Signature-Input: sig1=(\"@method\" \"@authority\" \"@path\" "
             "\"@query\");created=1618884473;keyid=\"fuzz-hmac-sha256\";"
             "alg=\"hmac-sha256\"\r\n") != std::string::npos,
         "HMAC signing did not emit its default Signature-Input components");
  Expect(hmac_request.find("Signature: sig1=:") != std::string::npos,
         "HMAC signing did not emit a Signature field");

  if (had_created) {
    (void)setenv("CURL_HTTPSIG_CREATED", saved_created.c_str(), 1);
  } else {
    (void)unsetenv("CURL_HTTPSIG_CREATED");
  }
  if (had_force_time) {
    (void)setenv("CURL_FORCETIME", saved_force_time.c_str(), 1);
  } else {
    (void)unsetenv("CURL_FORCETIME");
  }
}
#endif

/// Construct the common complete-response shape used by TLS behavior tests.
Scenario MakeTlsScenario(const std::string &path, const std::string &body) {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTPS);
  scenario.set_host_path("tls.test/" + path);
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(body.size()) +
      "\r\n\r\n" + body);
  return scenario;
}

/// Apply options in RunScenario's production order and retain the exact
/// completion result. This keeps the tests on the same socketpair/multi path
/// as fuzz inputs while making failure-path assertions deterministic.
TlsTransferResult DriveTlsScenario(const Scenario &scenario) {
  proto_fuzzer::ScopedTraceReset trace_reset;
  TlsTransferResult result;
  proto_fuzzer::TransferSession transfer;
  Expect(transfer.PrepareInputFiles(
             scenario, proto_fuzzer::ScenarioRunMode::kTlsCoverage),
         "TLS test could not prepare its anonymous input files");
  Expect(transfer.Initialize(), "TLS test could not allocate an easy handle");
  CURL *easy = transfer.easy();
  transfer.ApplyBaseline(scenario);
  (void)curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, kTlsIntegrationTimeoutMs);
  (void)curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS,
                         kTlsIntegrationTimeoutMs);
  const std::string url = "https://" + scenario.host_path();
  curl_easy_setopt(easy, CURLOPT_URL, url.c_str());

  proto_fuzzer::TlsMockServer server(scenario);
  server.Install(easy);
  transfer.ApplyInputFiles();
  for (const auto &option : scenario.options()) {
    Expect(proto_fuzzer::ApplySetOption(easy, option) == CURLE_OK,
           "TLS scenario option was rejected by curl");
  }
  transfer.ApplyPinnedPublicKeyFile();
  Expect(transfer.ApplyTlsClientCredentialProfile(
             scenario.tls_client_credential_profile()) == CURLE_OK,
         "TLS client-credential profile was rejected during setup");
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &CollectResponse);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &result.response);
  TraceCapture trace;
  if (scenario.tls_ocsp_staple_profile() !=
      curl::fuzzer::proto::TLS_OCSP_STAPLE_NONE) {
    curl_easy_setopt(easy, CURLOPT_VERBOSE, 1L);
  }
  if (scenario.tls_handshake_profile() ==
          curl::fuzzer::proto::TLS_HANDSHAKE_OPENSSL_CLOSE_NOTIFY ||
      scenario.tls_handshake_profile() ==
          curl::fuzzer::proto::TLS_HANDSHAKE_OPENSSL_HELLO_REQUEST ||
      scenario.tls_ocsp_staple_profile() !=
          curl::fuzzer::proto::TLS_OCSP_STAPLE_NONE) {
    curl_easy_setopt(easy, CURLOPT_DEBUGFUNCTION, &CaptureTrace);
    curl_easy_setopt(easy, CURLOPT_DEBUGDATA, &trace);
  }

  result.code = server.DriveScenario(easy, scenario);
  result.trace = trace.text;
  struct curl_certinfo *certificate_info = nullptr;
  (void)curl_easy_getinfo(easy, CURLINFO_SSL_VERIFYRESULT,
                          &result.verify_result);
  (void)curl_easy_getinfo(easy, CURLINFO_EARLYDATA_SENT_T,
                          &result.early_data_sent);
  if (curl_easy_getinfo(easy, CURLINFO_CERTINFO, &certificate_info) ==
          CURLE_OK &&
      certificate_info != nullptr) {
    result.certificate_count = certificate_info->num_of_certs;
    for (int certificate_index = 0;
         certificate_index < certificate_info->num_of_certs;
         ++certificate_index) {
      for (const curl_slist *entry =
               certificate_info->certinfo[certificate_index];
           entry != nullptr; entry = entry->next) {
        if (entry->data != nullptr) {
          result.certificate_info.emplace_back(entry->data);
        }
      }
    }
  }
  result.saw_live_tls_session = server.saw_live_tls_session();
  result.exported_session_count = server.exported_session_count();
  result.imported_session_count = server.imported_session_count();
  result.negotiated_version = server.negotiated_tls_version();
  result.handshake_count = server.completed_handshake_count();
  result.reused_session_count = server.reused_session_count();
  result.write_retry_count = server.write_retry_count();
  result.ech_status = server.ech_status();
  result.ech_inner_name = server.ech_inner_name();
  result.ech_outer_name = server.ech_outer_name();

  transfer.Close();
  return result;
}

struct FreshTlsSessionResult {
  CURLcode first_result = CURLE_FAILED_INIT;
  CURLcode import_result = CURLE_FAILED_INIT;
  CURLcode second_result = CURLE_FAILED_INIT;
  std::string first_response;
  std::size_t exported_session_count = 0;
  std::size_t imported_session_count = 0;
  std::size_t handshake_count = 0;
  std::size_t reused_session_count = 0;
  bool archive_complete = false;
};

/// Configure the first transfer through the same retained-option owner as the
/// production runner.
CURLcode DriveTlsReplayTransfer(proto_fuzzer::TransferSession *transfer,
                                proto_fuzzer::TlsMockServer *server,
                                const Scenario &scenario,
                                std::string *response) {
  Expect(transfer->PrepareInputFiles(
             scenario, proto_fuzzer::ScenarioRunMode::kTlsCoverage),
         "fresh-cache test could not prepare input files");
  Expect(transfer->Initialize(),
         "fresh-cache test could not allocate an easy handle");
  CURL *easy = transfer->easy();
  transfer->ApplyBaseline(scenario);
  const std::string url = "https://" + scenario.host_path();
  (void)curl_easy_setopt(easy, CURLOPT_URL, url.c_str());
  server->Install(easy);
  transfer->ApplyInputFiles();
  for (const auto &option : scenario.options()) {
    Expect(proto_fuzzer::ApplySetOption(easy, option) == CURLE_OK,
           "fresh-cache TLS option was rejected");
  }
  transfer->ApplyPinnedPublicKeyFile();
  Expect(transfer->ApplyTlsClientCredentialProfile(
             scenario.tls_client_credential_profile()) == CURLE_OK,
         "fresh-cache client credential was rejected");
  (void)curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &CollectResponse);
  (void)curl_easy_setopt(easy, CURLOPT_WRITEDATA, response);
  auto *request_data = transfer->InstallRequestData(scenario);
  Expect(request_data != nullptr,
         "fresh-cache request data could not be installed");
  server->ConfigureRequestData(request_data);
  return server->DriveScenario(easy, scenario);
}

FreshTlsSessionResult DriveFreshTlsSessionScenario(
    curl::fuzzer::proto::TlsSessionCacheProfile profile,
    std::uint64_t ssl_version) {
  Scenario scenario = MakeTlsScenario("fresh-session", "replay");
  scenario.set_tls_session_cache_profile(profile);
  AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_SESSIONID_CACHE,
                true);
  if (ssl_version != 0) {
    AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_SSLVERSION,
                  ssl_version);
  }

  FreshTlsSessionResult result;
  proto_fuzzer::TlsMockServer server(scenario);
  {
    proto_fuzzer::TransferSession first;
    result.first_result = DriveTlsReplayTransfer(&first, &server, scenario,
                                                 &result.first_response);
  }

  const std::string url = "https://" + scenario.host_path();
  const proto_fuzzer::TlsSessionReplayResult replay =
      proto_fuzzer::ReplayTlsSession(scenario, url, &server);
  result.import_result = replay.import_result;
  result.second_result = replay.transfer_result;

  const auto &archive = server.session_archive();
  result.archive_complete =
      !archive.empty() && !archive.session_key().empty() &&
      !archive.salted_hash().empty() && !archive.session_data().empty();
  const volatile curl_off_t valid_until = archive.valid_until();
  const volatile int ietf_tls_id = archive.ietf_tls_id();
  const volatile std::size_t metadata_sizes[] = {archive.alpn().size(),
                                                 archive.early_data_max()};
  (void)valid_until;
  (void)ietf_tls_id;
  (void)metadata_sizes;
  result.exported_session_count = server.exported_session_count();
  result.imported_session_count = server.imported_session_count();
  result.handshake_count = server.completed_handshake_count();
  result.reused_session_count = server.reused_session_count();
  return result;
}

void TestFreshTlsSessionCacheReplay() {
  const FreshTlsSessionResult tls12 = DriveFreshTlsSessionScenario(
      curl::fuzzer::proto::TLS_SESSION_CACHE_FRESH_SALTED_HASH,
      CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);
  Expect(tls12.first_result == CURLE_OK && tls12.second_result == CURLE_OK &&
             tls12.first_response == "replay",
         "fresh TLS 1.2 cache did not complete both transfers");
  Expect(tls12.import_result == CURLE_OK, "salted-hash replay import failed");
  Expect(tls12.exported_session_count == 1,
         "salted-hash replay did not export one session");
  Expect(tls12.imported_session_count == 1,
         "salted-hash replay did not import one session");
  Expect(tls12.archive_complete,
         "salted-hash replay did not retain complete metadata");
  Expect(tls12.handshake_count == 2,
         "fresh TLS 1.2 cache did not complete two handshakes");
#if !defined(CURL_FUZZER_EXPECT_GNUTLS) && !defined(CURL_FUZZER_EXPECT_MBEDTLS)
  Expect(tls12.reused_session_count == 1,
         "OpenSSL did not reuse the fresh TLS 1.2 session");
#endif

  const FreshTlsSessionResult tls13 = DriveFreshTlsSessionScenario(
      curl::fuzzer::proto::TLS_SESSION_CACHE_FRESH_SESSION_KEY,
      CURL_SSLVERSION_TLSv1_3 | CURL_SSLVERSION_MAX_TLSv1_3);
  Expect(tls13.first_result == CURLE_OK && tls13.second_result == CURLE_OK &&
             tls13.handshake_count == 2,
         "session-key replay did not complete two TLS 1.3 transfers");
#if !defined(CURL_FUZZER_EXPECT_GNUTLS) && !defined(CURL_FUZZER_EXPECT_MBEDTLS)
  Expect(tls13.import_result == CURLE_OK && tls13.exported_session_count == 1 &&
             tls13.imported_session_count == 1,
         "OpenSSL session-key replay did not move one TLS 1.3 session");
  Expect(tls13.reused_session_count == 1,
         "OpenSSL did not reuse the fresh TLS 1.3 session");
#endif

  const FreshTlsSessionResult malformed = DriveFreshTlsSessionScenario(
      curl::fuzzer::proto::TLS_SESSION_CACHE_MALFORMED_SALTED_HASH,
      CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);
  Expect(malformed.first_result == CURLE_OK &&
             malformed.second_result == CURLE_OK &&
             malformed.import_result == CURLE_BAD_FUNCTION_ARGUMENT &&
             malformed.exported_session_count == 1 &&
             malformed.imported_session_count == 0 &&
             malformed.handshake_count == 2 &&
             malformed.reused_session_count == 0,
         "malformed salted hash did not fail before a full second handshake");
}

bool HasCertificateInfoPrefix(const TlsTransferResult &result,
                              const std::string &prefix) {
  for (const std::string &entry : result.certificate_info) {
    if (entry.compare(0, prefix.size(), prefix) == 0) {
      return true;
    }
  }
  return false;
}

void TestTlsServerCompletesVerifiedTransfer() {
  Scenario scenario = MakeTlsScenario("tls13", "tls");
  AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_CERTINFO, true);

  const TlsTransferResult result = DriveTlsScenario(scenario);
  Expect(result.code == CURLE_OK, "verified TLS transfer did not complete");
  Expect(result.response == "tls",
         "verified TLS peer did not deliver decrypted HTTP data");
  Expect(result.verify_result == 0,
         "TLS peer certificate did not verify against the in-memory CA");
  Expect(result.certificate_count >= 1,
         "TLS transfer did not materialize certificate-chain information");
  Expect(result.saw_live_tls_session,
         "TLS transfer did not expose its backend session through getinfo");
  Expect(result.negotiated_version == TLS1_3_VERSION,
         "default TLS seed no longer negotiates TLS 1.3");
  Expect(result.handshake_count == 1,
         "single TLS transfer completed an unexpected number of handshakes");
}

void TestTlsHostnameMismatchIsRejected() {
  constexpr curl::fuzzer::proto::TlsOcspStapleProfile kProfiles[] = {
      curl::fuzzer::proto::TLS_OCSP_STAPLE_NONE,
#if !defined(CURL_FUZZER_EXPECT_MBEDTLS)
      curl::fuzzer::proto::TLS_OCSP_STAPLE_GOOD,
#endif
  };
  for (const auto profile : kProfiles) {
    Scenario scenario = MakeTlsScenario("hostname-mismatch", "unreachable");
    scenario.set_host_path("wrong.test/hostname-mismatch");
    scenario.set_tls_ocsp_staple_profile(profile);
    if (profile != curl::fuzzer::proto::TLS_OCSP_STAPLE_NONE) {
      AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_VERIFYSTATUS,
                    true);
    }

    const TlsTransferResult result = DriveTlsScenario(scenario);
    Expect(result.code == CURLE_PEER_FAILED_VERIFICATION,
           "TLS peer certificate was accepted for a mismatched hostname");
    Expect(result.response.empty(),
           "curl delivered HTTP data after rejecting the peer hostname");
  }
}

#ifdef CURL_FUZZER_HAS_CERTINFO_ALL_KEY_TYPES
void TestTlsAllKeyTypesReachCertificateInfo() {
  Scenario scenario = MakeTlsScenario("certinfo-all-key-types", "keys");
  scenario.set_tls_certificate_chain(
      curl::fuzzer::proto::TLS_CERTIFICATE_CHAIN_ALL_KEY_TYPES);
  AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_CERTINFO, true);

  const TlsTransferResult result = DriveTlsScenario(scenario);
  Expect(result.code == CURLE_OK && result.response == "keys",
         "all-key-types TLS chain did not complete a verified transfer");
  Expect(result.verify_result == 0,
         "auxiliary certificate types changed leaf verification");
  Expect(result.certificate_count == 4,
         "all-key-types TLS peer did not send every selected certificate");
  Expect(HasCertificateInfoPrefix(result, "RSA Public Key:"),
         "RSA certificate did not reach curl's certificate-info formatter");
#ifndef OPENSSL_NO_DSA
  Expect(HasCertificateInfoPrefix(result, "dsa(p):"),
         "DSA certificate did not reach curl's certificate-info formatter");
#endif
#ifdef CURL_FUZZER_EXPECT_GNUTLS
  // The shared ASN.1 parser recognizes X9.42 dhpublicnumber keys, whereas
  // this PKCS#3 fixture deliberately uses dhKeyAgreement to exercise
  // OpenSSL's EVP_PKEY_DH formatter in the default build.
  Expect(HasCertificateInfoPrefix(result,
                                  "Public Key Algorithm:1.2.840.113549.1.3.1"),
         "PKCS#3 DH certificate did not reach curl's ASN.1 formatter");
#else
  Expect(HasCertificateInfoPrefix(result, "dh(p):"),
         "DH certificate did not reach ossl_certchain's key formatter");
#endif
  Expect(HasCertificateInfoPrefix(result, "Serial Number:-"),
         "negative certificate serial did not reach certificate info");
}
#endif

void TestTls12OptionsForceNegotiatedVersion() {
  Scenario scenario = MakeTlsScenario("tls12", "tls12");
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_SSLVERSION,
                CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);
#ifdef CURL_FUZZER_EXPECT_GNUTLS
  // GnuTLS treats CURLOPT_SSL_CIPHER_LIST as its complete priority language;
  // curves and signature algorithms are selected through the same expression.
  AddStringOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_CIPHER_LIST,
                  "NORMAL:-VERS-ALL:+VERS-TLS1.2");
#elif defined(CURL_FUZZER_EXPECT_MBEDTLS)
  // mbedTLS consumes the shared curl cipher-suite names, but does not expose
  // separate curve or signature-algorithm controls through this backend.
  AddStringOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_CIPHER_LIST,
                  "ECDHE-ECDSA-AES128-GCM-SHA256");
#else
  AddStringOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_CIPHER_LIST,
                  "ECDHE-ECDSA-AES128-GCM-SHA256");
  AddStringOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_EC_CURVES,
                  "P-256");
  AddStringOption(&scenario,
                  curl::fuzzer::proto::CURLOPT_SSL_SIGNATURE_ALGORITHMS,
                  "ecdsa_secp256r1_sha256");
#endif

  const TlsTransferResult result = DriveTlsScenario(scenario);
  Expect(result.code == CURLE_OK && result.response == "tls12",
         "forced TLS 1.2 seed did not complete");
  Expect(result.negotiated_version == TLS1_2_VERSION,
         "SSLVERSION limits did not force TLS 1.2");
  Expect(result.handshake_count == 1,
         "TLS 1.2 transfer completed an unexpected number of handshakes");
  Expect(result.exported_session_count == 1,
         "TLS 1.2 transfer did not retain one exported session");
  Expect(result.imported_session_count == 1,
         "TLS 1.2 transfer did not import its copied session");
}

void TestTlsPublicKeyPins() {
  Scenario matching = MakeTlsScenario("matching-pin", "pinned");
  AddStringOption(&matching, curl::fuzzer::proto::CURLOPT_PINNEDPUBLICKEY,
                  proto_fuzzer::tls_test_credentials::kPublicKeyPin);
  const TlsTransferResult matching_result = DriveTlsScenario(matching);
  Expect(matching_result.code == CURLE_OK &&
             matching_result.response == "pinned",
         "matching in-memory public-key pin was rejected");

  Scenario mismatch = MakeTlsScenario("mismatched-pin", "unreachable");
  AddStringOption(&mismatch, curl::fuzzer::proto::CURLOPT_PINNEDPUBLICKEY,
                  "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
  const TlsTransferResult mismatch_result = DriveTlsScenario(mismatch);
  Expect(
      mismatch_result.code == CURLE_SSL_PINNEDPUBKEYNOTMATCH,
      "mismatched in-memory public-key pin did not reach curl's pin failure");
  Expect(mismatch_result.response.empty(),
         "curl delivered HTTP data after rejecting the peer's public key");
  Expect(mismatch_result.verify_result == 0,
         "ordinary certificate verification failed before the pin comparison");

  const std::string path = std::string(PROTO_FUZZER_SCENARIO_DIR) +
                           "/https/https_pinned_public_key_pem.textproto";
  std::ifstream input(path);
  Expect(input.is_open(), "could not read the PEM public-key pin seed");
  const std::string text((std::istreambuf_iterator<char>(input)),
                         std::istreambuf_iterator<char>());
  Scenario pem;
  Expect(test_support::ParseAndLowerProjectedScenario<
             proto_fuzzer::generated::FastHttpsTraits>(text, &pem),
         "could not parse the PEM public-key pin seed");
  proto_fuzzer::NormalizeScenarioForTarget(
      &pem, proto_fuzzer::generated::FastHttpsTraits::kProfile,
      &proto_fuzzer::generated::FastHttpsTraits::PruneConditionalEligibility);
  Expect(!pem.pinned_public_key_file().empty() && pem.options_size() == 1 &&
             pem.options(0).option_id() ==
                 curl::fuzzer::proto::CURLOPT_PINNEDPUBLICKEY &&
             pem.options(0).string_value() ==
                 "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
         "PEM public-key pin seed lost its competing pin inputs");

  const TlsTransferResult pem_result = DriveTlsScenario(pem);
  Expect(pem_result.code == CURLE_OK && pem_result.response == "pinned-pem",
         "matching PEM public-key pin did not override the mismatched digest");
  Expect(pem_result.verify_result == 0,
         "ordinary certificate verification failed before the PEM pin check");
}

void TestTlsOpenSslCloseNotifyProfile() {
  const std::string path = std::string(PROTO_FUZZER_SCENARIO_DIR) +
                           "/https/https_tls_openssl_close_notify.textproto";
  std::ifstream input(path);
  Expect(input.is_open(), "could not read the OpenSSL close-notify seed");
  const std::string text((std::istreambuf_iterator<char>(input)),
                         std::istreambuf_iterator<char>());
  Scenario scenario;
  Expect(test_support::ParseAndLowerProjectedScenario<
             proto_fuzzer::generated::FastHttpsTraits>(text, &scenario),
         "could not parse the OpenSSL close-notify seed");
  proto_fuzzer::NormalizeScenarioForTarget(
      &scenario, proto_fuzzer::generated::FastHttpsTraits::kProfile,
      &proto_fuzzer::generated::FastHttpsTraits::PruneConditionalEligibility);
  Expect(scenario.tls_handshake_profile() ==
             curl::fuzzer::proto::TLS_HANDSHAKE_OPENSSL_CLOSE_NOTIFY,
         "HTTPS policy discarded the OpenSSL close-notify profile");

  const TlsTransferResult result = DriveTlsScenario(scenario);
#if defined(CURL_FUZZER_EXPECT_GNUTLS) || defined(CURL_FUZZER_EXPECT_MBEDTLS)
  Expect(result.code == CURLE_OK && result.response == "unreachable" &&
             result.verify_result == 0 && result.handshake_count == 1,
         "non-OpenSSL client did not treat the OpenSSL close as a normal TLS "
         "transfer");
#else
  Expect(result.code == CURLE_SSL_CONNECT_ERROR,
         "pre-handshake close_notify was not a terminal TLS error");
  Expect(result.trace.find("SSL_ERROR_ZERO_RETURN") != std::string::npos,
         "curl did not identify the clean OpenSSL handshake close");
  Expect(result.response.empty() && result.handshake_count == 0,
         "clean handshake close reached encrypted application data");
#endif
}

void TestTlsOpenSslHelloRequestProfile() {
  const std::string path = std::string(PROTO_FUZZER_SCENARIO_DIR) +
                           "/https/https_tls_openssl_hello_request.textproto";
  std::ifstream input(path);
  Expect(input.is_open(), "could not read the OpenSSL HelloRequest seed");
  const std::string text((std::istreambuf_iterator<char>(input)),
                         std::istreambuf_iterator<char>());
  Scenario scenario;
  Expect(test_support::ParseAndLowerProjectedScenario<
             proto_fuzzer::generated::FastHttpsTraits>(text, &scenario),
         "could not parse the OpenSSL HelloRequest seed");
  proto_fuzzer::NormalizeScenarioForTarget(
      &scenario, proto_fuzzer::generated::FastHttpsTraits::kProfile,
      &proto_fuzzer::generated::FastHttpsTraits::PruneConditionalEligibility);
  Expect(scenario.tls_handshake_profile() ==
             curl::fuzzer::proto::TLS_HANDSHAKE_OPENSSL_HELLO_REQUEST,
         "HTTPS policy discarded the fixed HelloRequest profile");

  const TlsTransferResult result = DriveTlsScenario(scenario);
#if defined(CURL_FUZZER_EXPECT_GNUTLS) || defined(CURL_FUZZER_EXPECT_MBEDTLS)
  Expect(
      result.code == CURLE_OK && result.response == "unreachable" &&
          result.verify_result == 0 && result.handshake_count == 1,
      "non-OpenSSL client did not treat HelloRequest as a normal TLS transfer");
#else
  Expect(result.code == CURLE_SSL_CONNECT_ERROR,
         "pre-handshake HelloRequest was not a terminal TLS error");
  Expect(result.trace.find("Hello request") != std::string::npos,
         "OpenSSL message trace did not classify the HelloRequest record");
  Expect(result.response.empty() && result.handshake_count == 0,
         "HelloRequest terminal reached encrypted application data");
#endif
}

void TestTlsClientCredentialPemCompletesVerifiedTransfer() {
  Scenario scenario = MakeTlsScenario("client-pem", "client-pem");
  scenario.set_tls_client_credential_profile(
      curl::fuzzer::proto::TLS_CLIENT_CREDENTIAL_VALID_PEM);
  const TlsTransferResult result = DriveTlsScenario(scenario);
  Expect(result.code == CURLE_OK && result.response == "client-pem",
         "valid PEM client credential did not complete the TLS transfer");
  Expect(result.verify_result == 0 && result.handshake_count == 1,
         "valid PEM client credential did not retain verified TLS");
}

#if !defined(CURL_FUZZER_EXPECT_GNUTLS) && !defined(CURL_FUZZER_EXPECT_MBEDTLS)
void TestTlsClientCredentialProfilesFailInsideOwnedInputs() {
  constexpr curl::fuzzer::proto::TlsClientCredentialProfile kProfiles[] = {
      curl::fuzzer::proto::TLS_CLIENT_CREDENTIAL_MALFORMED_PKCS12,
      curl::fuzzer::proto::TLS_CLIENT_CREDENTIAL_ENGINE_DEV_NULL,
      curl::fuzzer::proto::TLS_CLIENT_CREDENTIAL_DEFAULT_PROVIDER_DEV_NULL,
      curl::fuzzer::proto::TLS_CLIENT_CREDENTIAL_UNLOADED_PROVIDER_DEV_NULL,
  };
  for (const auto profile : kProfiles) {
    Scenario scenario = MakeTlsScenario("client-credential", "unreachable");
    scenario.set_tls_client_credential_profile(profile);
    const TlsTransferResult result = DriveTlsScenario(scenario);
    Expect(result.code != CURLE_OK,
           "invalid harness-owned client credential unexpectedly completed");
    Expect(result.response.empty() && result.handshake_count == 0,
           "client credential failure reached encrypted application data");
  }
}
#endif

#if !defined(CURL_FUZZER_EXPECT_MBEDTLS)
void TestTlsCertificateStatusRequestRejectsMissingStaple() {
  Scenario scenario = MakeTlsScenario("cert-status", "status-probe");
  AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_VERIFYSTATUS, true);
  const TlsTransferResult result = DriveTlsScenario(scenario);
  Expect(result.code == CURLE_SSL_INVALIDCERTSTATUS,
         "missing stapled status did not reach backend status validation");
  Expect(result.response.empty(),
         "curl delivered HTTP data after rejecting missing certificate status");
}

void TestTlsGoodOcspStapleCompletesTransfer() {
  constexpr curl::fuzzer::proto::TlsCertificateChainProfile kChains[] = {
      curl::fuzzer::proto::TLS_CERTIFICATE_CHAIN_DEFAULT_EC,
      curl::fuzzer::proto::TLS_CERTIFICATE_CHAIN_ALL_KEY_TYPES,
  };
  for (const auto chain : kChains) {
    Scenario scenario = MakeTlsScenario("ocsp-good", "ocsp-good");
    scenario.set_tls_certificate_chain(chain);
    scenario.set_tls_ocsp_staple_profile(
        curl::fuzzer::proto::TLS_OCSP_STAPLE_GOOD);
    AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_VERIFYSTATUS,
                  true);
    const TlsTransferResult result = DriveTlsScenario(scenario);
    Expect(result.code == CURLE_OK && result.response == "ocsp-good",
           "valid stapled OCSP status did not complete the HTTPS transfer");
    Expect(result.verify_result == 0 && result.handshake_count == 1,
           "valid stapled OCSP status did not retain verified TLS");
  }
}

void TestTlsSha256OcspCertIdProfile() {
  Scenario scenario = MakeTlsScenario("ocsp-sha256-cert-id", "ocsp-sha256");
  scenario.set_tls_ocsp_staple_profile(
      curl::fuzzer::proto::TLS_OCSP_STAPLE_SHA256_CERT_ID);
  AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_VERIFYSTATUS, true);
  const TlsTransferResult result = DriveTlsScenario(scenario);
#ifdef CURL_FUZZER_EXPECT_GNUTLS
  Expect(result.code == CURLE_OK && result.response == "ocsp-sha256" &&
             result.verify_result == 0 && result.handshake_count == 1,
         "GnuTLS did not accept the valid SHA-256 OCSP CertID");
#else
  Expect(result.code == CURLE_SSL_INVALIDCERTSTATUS && result.response.empty(),
         "OpenSSL did not reject the non-SHA-1 OCSP CertID lookup");
  Expect(result.trace.find("Could not find certificate ID") !=
             std::string::npos,
         "SHA-256 CertID staple was not delivered to OpenSSL curl");
#endif
}

void TestTlsInvalidOcspStapleProfilesAreRejected() {
  constexpr curl::fuzzer::proto::TlsOcspStapleProfile kProfiles[] = {
      curl::fuzzer::proto::TLS_OCSP_STAPLE_REVOKED,
      curl::fuzzer::proto::TLS_OCSP_STAPLE_UNKNOWN,
      curl::fuzzer::proto::TLS_OCSP_STAPLE_TRY_LATER,
      curl::fuzzer::proto::TLS_OCSP_STAPLE_EMPTY_SUCCESSFUL,
      curl::fuzzer::proto::TLS_OCSP_STAPLE_EXPIRED,
      curl::fuzzer::proto::TLS_OCSP_STAPLE_BAD_SIGNATURE,
  };
  for (const auto profile : kProfiles) {
    Scenario scenario = MakeTlsScenario("ocsp-invalid", "unreachable");
    scenario.set_tls_ocsp_staple_profile(profile);
    AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_VERIFYSTATUS,
                  true);
#ifdef CURL_FUZZER_EXPECT_GNUTLS
    // GnuTLS otherwise rejects these semantic statuses during its earlier
    // peer-chain verification. Disabling that separate check reaches curl's
    // dedicated gtls_verify_ocsp_status parser and status switch. Signature
    // and time failures still need peer verification enabled.
    if (profile == curl::fuzzer::proto::TLS_OCSP_STAPLE_REVOKED ||
        profile == curl::fuzzer::proto::TLS_OCSP_STAPLE_UNKNOWN ||
        profile == curl::fuzzer::proto::TLS_OCSP_STAPLE_TRY_LATER ||
        profile == curl::fuzzer::proto::TLS_OCSP_STAPLE_EMPTY_SUCCESSFUL) {
      AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_VERIFYPEER,
                    false);
    }
#endif
    const TlsTransferResult result = DriveTlsScenario(scenario);
#ifdef CURL_FUZZER_EXPECT_GNUTLS
    if (profile == curl::fuzzer::proto::TLS_OCSP_STAPLE_EXPIRED) {
      Expect(result.code == CURLE_PEER_FAILED_VERIFICATION,
             "expired GnuTLS staple escaped peer verification");
    } else {
      Expect(result.code == CURLE_SSL_INVALIDCERTSTATUS,
             "invalid stapled OCSP profile escaped certificate-status failure");
    }
#else
    Expect(result.code == CURLE_SSL_INVALIDCERTSTATUS,
           "invalid stapled OCSP profile escaped certificate-status failure");
#endif
    Expect(result.response.empty(),
           "invalid stapled OCSP profile reached HTTP application data");
  }
}
#endif

void TestTlsRedirectReusesSession() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTPS);
  scenario.set_host_path("tls.test/start");
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_FOLLOWLOCATION, 1);
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_MAXREDIRS, 2);
  AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_SESSIONID_CACHE,
                true);
#ifdef CURL_FUZZER_EXPECT_GNUTLS
  // GnuTLS receives TLS 1.3 tickets after the handshake, while this bounded
  // peer closes as soon as the scripted response is complete. Use TLS 1.2 so
  // the second connection deterministically exercises its session cache.
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_SSLVERSION,
                CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);
  AddStringOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_CIPHER_LIST,
                  "NORMAL:-VERS-ALL:+VERS-TLS1.2");
#elif defined(CURL_FUZZER_EXPECT_MBEDTLS)
  // Curl disables mbedTLS session tickets, so use TLS 1.2 session IDs for a
  // deterministic resumption before the bounded peer closes the connection.
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_SSLVERSION,
                CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_TLSv1_2);
#endif
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 302 Found\r\nLocation: https://tls.test/final\r\nConnection: "
      "close\r\nContent-Length: 0\r\n\r\n");
  scenario.add_subsequent_connections()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nresumed");

  const TlsTransferResult result = DriveTlsScenario(scenario);
  Expect(result.code == CURLE_OK && result.response == "resumed",
         "TLS redirect did not reach its final response");
  Expect(result.handshake_count == 2,
         "TLS redirect did not complete exactly two handshakes");
  Expect(result.reused_session_count == 1,
         "TLS redirect's second connection did not resume its session");
}

void TestTlsEarlyDataPolicyUsesBoundedLastOption() {
  Scenario suffix;
  for (std::size_t i = 0; i < proto_fuzzer::scenario_limits::kMaxOptions; ++i) {
    AddBoolOption(&suffix, curl::fuzzer::proto::CURLOPT_HTTPGET, true);
  }
  AddUintOption(&suffix, curl::fuzzer::proto::CURLOPT_SSL_OPTIONS,
                CURLSSLOPT_EARLYDATA);
  Expect(proto_fuzzer::EarlyDataPolicyForScenario(suffix) ==
             proto_fuzzer::TlsEarlyDataPolicy::kDisabled,
         "option suffix enabled TLS early data on the peer");

  Scenario overridden;
  AddUintOption(&overridden, curl::fuzzer::proto::CURLOPT_SSL_OPTIONS,
                CURLSSLOPT_EARLYDATA);
  AddUintOption(&overridden, curl::fuzzer::proto::CURLOPT_SSL_OPTIONS, 0);
  Expect(proto_fuzzer::EarlyDataPolicyForScenario(overridden) ==
             proto_fuzzer::TlsEarlyDataPolicy::kDisabled,
         "earlier SSL_OPTIONS value overrode the final retained value");

  overridden.mutable_options(1)->set_uint_value(CURLSSLOPT_EARLYDATA);
  Expect(proto_fuzzer::EarlyDataPolicyForScenario(overridden) ==
             proto_fuzzer::TlsEarlyDataPolicy::kAdvertiseAndReject,
         "final CURLSSLOPT_EARLYDATA did not enable the peer policy");
}

void TestTls13EarlyDataIsRejectedAndReplayed() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTPS);
  scenario.set_host_path("tls.test/early-data");
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_FOLLOWLOCATION, 1);
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_MAXREDIRS, 2);
  AddBoolOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_SESSIONID_CACHE,
                true);
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_SSLVERSION,
                CURL_SSLVERSION_TLSv1_3 | CURL_SSLVERSION_MAX_TLSv1_3);
  AddUintOption(&scenario, curl::fuzzer::proto::CURLOPT_SSL_OPTIONS,
                CURLSSLOPT_EARLYDATA);
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 302 Found\r\nLocation: https://tls.test/final\r\nConnection: "
      "close\r\nContent-Length: 0\r\n\r\n");
  scenario.add_subsequent_connections()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly");

  const TlsTransferResult result = DriveTlsScenario(scenario);
  Expect(result.code == CURLE_OK && result.response == "early",
         "rejected TLS early data was not replayed after the handshake");
  Expect(result.negotiated_version == TLS1_3_VERSION,
         "early-data scenario did not retain TLS 1.3");
  Expect(result.handshake_count == 2,
         "early-data scenario did not complete exactly two handshakes");
#ifdef CURL_FUZZER_EXPECT_MBEDTLS
  Expect(result.early_data_sent == 0,
         "mbedTLS unexpectedly reported TLS early-data bytes");
#else
  Expect(result.reused_session_count == 1,
         "early-data connection did not resume the advertised session");
  Expect(result.early_data_sent < 0,
         "curl did not report the server-rejected early-data request");
#endif
}

void TestTlsWriteRetryKeepsItsOriginalBoundary() {
  constexpr std::size_t kInitialBodySize = 1024 * 1024;
  constexpr std::size_t kChunkCount =
      proto_fuzzer::scenario_limits::kMaxResponseChunks;
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTPS);
  scenario.set_host_path("tls.test/write-retry");
  std::string expected(kInitialBodySize, 'a');
  for (std::size_t index = 0; index < kChunkCount; ++index) {
    scenario.mutable_connection()->add_on_readable("b");
    expected.push_back('b');
  }
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(expected.size()) +
      "\r\n\r\n" + std::string(kInitialBodySize, 'a'));

  const TlsTransferResult result = DriveTlsScenario(scenario);
  Expect(result.write_retry_count > 0,
         "large TLS response did not exercise SSL_write_ex retry handling");
  Expect(result.code == CURLE_OK && result.response == expected,
         "appending a response chunk corrupted an outstanding TLS write retry");
}

#if defined(CURL_FUZZER_HAS_ECH) && !defined(OPENSSL_NO_ECH)
void TestTlsEchCompletesEncryptedClientHello() {
  Scenario scenario = MakeTlsScenario("ech-success", "ech");
  AddStringOption(&scenario, curl::fuzzer::proto::CURLOPT_ECH,
                  std::string("ecl:") +
                      proto_fuzzer::tls_test_credentials::kEchConfigListBase64);

  const TlsTransferResult result = DriveTlsScenario(scenario);
  Expect(result.code == CURLE_OK && result.response == "ech",
         "ECH transfer did not complete over the encrypted ClientHello");
  Expect(result.handshake_count == 1,
         "ECH transfer completed an unexpected number of handshakes");
  Expect(result.ech_status == SSL_ECH_STATUS_SUCCESS,
         "OpenSSL server did not report successful ECH decryption");
  Expect(result.ech_inner_name == "tls.test",
         "ECH server did not recover tls.test from the inner ClientHello");
  Expect(result.ech_outer_name == "public.test",
         "ECH ClientHello did not retain the configured public outer name");
}
#endif

void TestH2ProxyCarriesAnHttpOriginResponse() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("origin.test/h2-proxy");
  auto *connection = scenario.mutable_connection();
  // An empty SETTINGS frame establishes the server side of the HTTP/2
  // session before curl submits CONNECT on stream 1.
  connection->set_initial_response(
      std::string("\x00\x00\x00\x04\x00\x00\x00\x00\x00", 9));
  // Acknowledge curl's settings and accept CONNECT with indexed :status=200.
  connection->add_on_readable(
      std::string("\x00\x00\x00\x04\x01\x00\x00\x00\x00"
                  "\x00\x00\x01\x01\x04\x00\x00\x00\x01\x88",
                  19));
  // The DATA payload is the byte stream seen by curl's inner HTTP/1.1
  // filter. END_STREAM also proves the proxy maps stream closure to EOF.
  connection->add_on_readable(
      std::string("\x00\x00\x28\x00\x01\x00\x00\x00\x01", 9) +
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "HTTP/2 proxy test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  (void)curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, kTlsIntegrationTimeoutMs);
  (void)curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS,
                         kTlsIntegrationTimeoutMs);
  curl_easy_setopt(easy, CURLOPT_URL, "http://origin.test/h2-proxy");

  std::string response;
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &CollectResponse);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &response);

  proto_fuzzer::H2ProxyMockServer server(scenario);
  server.Install(easy);
  const CURLcode code = server.DriveScenario(easy, scenario);

  Expect(code == CURLE_OK, "HTTP/2 CONNECT proxy transfer did not complete");
  Expect(server.negotiated_alpn() == "h2",
         "HTTP/2 proxy TLS handshake did not negotiate h2");
  Expect(server.completed_handshake_count() == 1,
         "HTTP/2 proxy completed an unexpected number of TLS handshakes");
  Expect(response == "OK",
         "HTTP/2 proxy did not preserve the tunneled HTTP response");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

void TestH2ForwardProxyConvertsAbsoluteFormRequest() {
  const std::string path = std::string(PROTO_FUZZER_SCENARIO_DIR) +
                           "/h2_proxy/h2_proxy_absolute_form.textproto";
  std::ifstream input(path);
  Expect(input.is_open(), "could not read the H2 forward-proxy seed");
  const std::string text((std::istreambuf_iterator<char>(input)),
                         std::istreambuf_iterator<char>());
  Scenario scenario;
  Expect(test_support::ParseAndLowerProjectedScenario<
             proto_fuzzer::generated::H2ProxyTraits>(text, &scenario),
         "could not parse the H2 forward-proxy seed");
  proto_fuzzer::NormalizeScenarioForTarget(
      &scenario, proto_fuzzer::generated::H2ProxyTraits::kProfile,
      &proto_fuzzer::generated::H2ProxyTraits::PruneConditionalEligibility);
  Expect(scenario.h2_forward_proxy(),
         "H2 proxy policy discarded the seed's forwarding mode");

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "H2 forward-proxy test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  const std::string url = "http://" + scenario.host_path();
  Expect(curl_easy_setopt(easy, CURLOPT_URL, url.c_str()) == CURLE_OK,
         "H2 forward-proxy test could not set its origin URL");

  OutgoingHeaderCapture outgoing;
  (void)curl_easy_setopt(easy, CURLOPT_VERBOSE, 1L);
  (void)curl_easy_setopt(easy, CURLOPT_DEBUGFUNCTION, &CaptureOutgoingHeaders);
  (void)curl_easy_setopt(easy, CURLOPT_DEBUGDATA, &outgoing);

  proto_fuzzer::H2ProxyMockServer server(scenario);
  server.Install(easy);
  Expect(proto_fuzzer::ApplyScenarioOptions(easy, scenario) == 0,
         "H2 forward-proxy seed unexpectedly applied scalar options");
  CURLcode code = CURLE_FAILED_INIT;
  {
    proto_fuzzer::ScenarioRequestData request_data(easy, scenario);
    server.ConfigureRequestData(&request_data);
    code = server.DriveScenario(easy, scenario);
  }

  long response_code = 0;
  long http_version = CURL_HTTP_VERSION_NONE;
  (void)curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &response_code);
  (void)curl_easy_getinfo(easy, CURLINFO_HTTP_VERSION, &http_version);
  Expect(code == CURLE_OK && response_code == 200 &&
             http_version == CURL_HTTP_VERSION_2_0,
         "H2 forward proxy did not complete its direct response stream");
  Expect(server.negotiated_alpn() == "h2" &&
             server.completed_handshake_count() == 1,
         "H2 forward proxy did not use one verified h2 connection");
  Expect(outgoing.bytes.rfind(
             "GET http://origin.test/absolute/path?item=one HTTP/2\r\n", 0) ==
             0,
         "H2 forward proxy did not feed an absolute-form target to cf-h2");
  Expect(outgoing.bytes.find("Host: origin.test\r\n") != std::string::npos &&
             outgoing.bytes.find("CONNECT ") == std::string::npos,
         "H2 forward proxy changed the parsed authority or used a tunnel");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

void TestHttp1ProxyConsumesChunkedAuthenticationResponse() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("origin.test/h1-proxy");
  auto *connection = scenario.mutable_connection();
  connection->set_proxy_protocol(curl::fuzzer::proto::PROXY_PROTOCOL_HTTP1);
  connection->add_on_readable("HTTP/1.1 407 Proxy Authentication Required\r\n"
                              "Proxy-Authenticate: Basic realm=\"fuzz\"\r\n"
                              "Transfer-Encoding: chunked\r\n\r\n"
                              "4\r\nfail\r\n0\r\n\r\n");

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "HTTP/1.1 proxy test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://origin.test/h1-proxy");

  proto_fuzzer::H2ProxyMockServer server(scenario);
  server.Install(easy);
  const CURLcode code = server.DriveScenario(easy, scenario);
  long connect_code = 0;
  (void)curl_easy_getinfo(easy, CURLINFO_HTTP_CONNECTCODE, &connect_code);

  Expect(code != CURLE_OK, "rejected HTTP/1.1 CONNECT unexpectedly completed");
  Expect(connect_code == 407,
         "HTTP/1.1 CONNECT did not retain the proxy response status");
  Expect(server.negotiated_alpn() == "http/1.1",
         "HTTP/1.1 proxy TLS handshake selected the wrong ALPN");
  Expect(server.client_transcript().find(
             "CONNECT origin.test:80 HTTP/1.1\r\n") != std::string::npos &&
             server.client_transcript().find("Proxy-Authorization:") ==
                 std::string::npos,
         "HTTP/1.1 proxy did not receive the unauthenticated CONNECT");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

void TestHttp1ProxyAddsPreemptiveAuthorizationHeader() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("origin.test/h1-proxy-auth");
  auto *auth = scenario.add_options();
  auth->set_option_id(curl::fuzzer::proto::CURLOPT_PROXYAUTH);
  auth->set_uint_value(CURLAUTH_BASIC);
  auto *credentials = scenario.add_options();
  credentials->set_option_id(curl::fuzzer::proto::CURLOPT_PROXYUSERPWD);
  credentials->set_string_value("fuzz:secret");
  auto *connection = scenario.mutable_connection();
  connection->set_proxy_protocol(curl::fuzzer::proto::PROXY_PROTOCOL_HTTP1);
  connection->add_on_readable("HTTP/1.1 407 Proxy Authentication Required\r\n"
                              "Proxy-Authenticate: Basic realm=\"fuzz\"\r\n"
                              "Content-Length: 0\r\n\r\n");

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "authenticated proxy test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://origin.test/h1-proxy-auth");

  proto_fuzzer::H2ProxyMockServer server(scenario);
  server.Install(easy);
  Expect(proto_fuzzer::ApplyScenarioOptions(easy, scenario) == 2,
         "authenticated proxy test did not apply both proxy options");
  const CURLcode code = server.DriveScenario(easy, scenario);

  Expect(code != CURLE_OK,
         "rejected authenticated CONNECT unexpectedly completed");
  Expect(server.client_transcript().find(
             "CONNECT origin.test:80 HTTP/1.1\r\n") != std::string::npos &&
             server.client_transcript().find(
                 "Proxy-Authorization: Basic ZnV6ejpzZWNyZXQ=\r\n") !=
                 std::string::npos,
         "HTTP/1.1 proxy did not receive the preemptive Basic header");

  curl_easy_cleanup(easy);
  connect_to.reset();
}
#endif

void TestTransferSessionRejectsUnsafeReconfiguration() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.add_request_headers("X-Session: retained");
  proto_fuzzer::TransferSession transfer;
  Expect(transfer.PrepareInputFiles(
             scenario, proto_fuzzer::ScenarioRunMode::kDeepHttpCoverage),
         "session rejected parser preparation before initialization");
  Expect(transfer.Initialize(), "session could not allocate easy");
  transfer.ApplyBaseline(scenario);
  Expect(transfer.ResetConfiguration(),
         "session rejected reset before installing callback owners");
  transfer.ApplyBaseline(scenario);
  Expect(!transfer.PrepareInputFiles(
             scenario, proto_fuzzer::ScenarioRunMode::kDeepHttpCoverage),
         "session allowed replacement of potentially retained file paths");
  auto *request_data = transfer.InstallRequestData(scenario);
  Expect(request_data != nullptr && request_data->stats().request_headers == 1,
         "session did not retain request headers");
  Expect(transfer.InstallRequestData(scenario) == nullptr,
         "session allowed replacement of a published request owner");
  Expect(!transfer.ResetConfiguration(),
         "session allowed reset with retained callback owners");
  transfer.Close();
  Expect(transfer.easy() == nullptr, "closed session still owns an easy");
  transfer.Close();
}

void TestTransferSessionPreparesAnonymousFileSource() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_FILE);
  scenario.set_file_source("0123456789");

  proto_fuzzer::TransferSession transfer;
  Expect(transfer.PrepareInputFiles(
             scenario, proto_fuzzer::ScenarioRunMode::kFileCoverage),
         "session rejected an anonymous FILE source");
  const char *path = transfer.FileSourcePath();
  Expect(path != nullptr &&
             std::string_view(path).rfind("/proc/self/fd/", 0) == 0,
         "FILE source did not use a session-owned procfs descriptor");
  std::ifstream input(path, std::ios::binary);
  const std::string contents((std::istreambuf_iterator<char>(input)),
                             std::istreambuf_iterator<char>());
  Expect(contents == "0123456789",
         "anonymous FILE source did not preserve the bounded bytes");
  Expect(transfer.Initialize(), "FILE source test could not allocate easy");
  Expect(!transfer.PrepareInputFiles(
             scenario, proto_fuzzer::ScenarioRunMode::kFileCoverage),
         "session replaced a FILE path retained by an initialized easy");
}

void TestTransferSessionCleansIncompleteSharedTransfers() {
  for (const auto drive_mode : {curl::fuzzer::proto::API_DRIVE_MULTI_PERFORM,
                                curl::fuzzer::proto::API_DRIVE_MULTI_SOCKET}) {
    Scenario scenario;
    scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
    scenario.mutable_connection()->set_initial_response(
        "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n");
    auto *plan = scenario.mutable_api_plan();
    plan->set_drive_mode(drive_mode);
    plan->set_attach_share(true);
    for (std::uint32_t selector = 0; selector < 9; ++selector) {
      plan->add_share_data_selectors(selector);
    }
    TestMockServer server(proto_fuzzer::MultiDrivePolicy::kFromApiPlan);
    server.SetKeepConnectionsOpen(true);
    {
      proto_fuzzer::TransferSession transfer;
      Expect(transfer.Initialize(),
             "incomplete session could not allocate easy");
      transfer.ApplyBaseline(scenario);
      (void)curl_easy_setopt(transfer.easy(), CURLOPT_URL,
                             "http://session.test/incomplete");
      server.Install(transfer.easy());
      auto *lifecycle =
          transfer.InstallApiLifecycle(*plan, "http://session.test/incomplete");
      Expect(lifecycle != nullptr, "session did not install API/share state");
      server.SetMultiObserver(
          [lifecycle](CURLM *multi) { lifecycle->SetActiveMulti(multi); });
      server.ConfigureRequestData(transfer.InstallRequestData(scenario));
      Expect(server.DriveScenario(transfer.easy(), scenario) ==
                 CURLE_FAILED_INIT,
             "incomplete session unexpectedly produced a completion message");
      Expect(server.opened_connection_count() == 1,
             "incomplete session did not open its local peer");
      // Destruction must detach request state, clean easy, then release share
      // callback state even though the bounded driver stopped mid-transfer.
    }
  }
}

void TestApiLifecycleCompletesSocketActionTransfer() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("api.test/");
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
      "6\r\n\r\n");
  scenario.mutable_connection()->add_on_readable("socket");

  auto *plan = scenario.mutable_api_plan();
  plan->set_duplicate_easy(true);
  plan->set_attach_share(true);
  plan->set_drive_mode(curl::fuzzer::proto::API_DRIVE_MULTI_SOCKET);
  plan->set_wake_multi(true);
  plan->set_guess_scheme_url(true);
  plan->set_probe_version_info(true);
  for (std::uint32_t selector = 0; selector < 9; ++selector) {
    plan->add_share_data_selectors(selector);
  }
  for (std::uint32_t selector = 0;
       selector < proto_fuzzer::scenario_limits::kMaxApiInfoSelectors;
       ++selector) {
    plan->add_easy_info_selectors(selector);
  }
  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "API lifecycle test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://api.test/");

  std::string response;
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &CollectResponse);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &response);

  TestMockServer server(proto_fuzzer::MultiDrivePolicy::kFromApiPlan);
  server.Install(easy);
  auto lifecycle = std::make_unique<proto_fuzzer::ApiLifecycle>(
      easy, *plan, "http://api.test/");
  {
    proto_fuzzer::ScenarioRequestData request_data(easy, scenario);
    server.ConfigureRequestData(&request_data);
    server.DriveScenario(easy, scenario);
    lifecycle->ProbeTransferResults(false);
    lifecycle->ProbeEasyDuplication();
  }

  Expect(response == "socket",
         "socket-action API drive did not complete the scripted HTTP response");
  Expect(lifecycle->guessed_scheme_url(),
         "public URL API did not infer FTP for the bounded hostname probe");
  Expect(lifecycle->version_info_probed() &&
             lifecycle->https_proxy_feature_present(),
         "public version API did not report HTTPS proxy support");

  curl_easy_cleanup(easy);
  lifecycle.reset();
  connect_to.reset();
}

void TestEasyPerformPreloadsIncrementalResponse() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("api.test/easy");
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n");
  scenario.mutable_connection()->add_on_readable("easy");

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "easy-perform test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://api.test/easy");

  std::string response;
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &CollectResponse);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &response);

  TestMockServer server;
  server.Install(easy);
  const CURLcode result = server.DriveEasyScenario(easy, scenario);

  Expect(
      result == CURLE_OK && response == "easy",
      "curl_easy_perform did not consume the preloaded incremental response");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

void TestEasyEventsPreloadsIncrementalResponse() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("api.test/events");
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n");
  scenario.mutable_connection()->add_on_readable("events");

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "event-based easy test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://api.test/events");

  std::string response;
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &CollectResponse);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &response);

  TestMockServer server;
  server.Install(easy);
  const CURLcode result = server.DriveEasyScenario(easy, scenario, true);

  Expect(result == CURLE_OK && response == "events",
         "curl_easy_perform_ev did not consume the preloaded response");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

void TestConnectOnlyExercisesDirectIo() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("api.test/connect-only");
  scenario.mutable_connection()->set_initial_response("server-data");
  scenario.mutable_upload()->set_data("client-data");

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "CONNECT_ONLY test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://api.test/connect-only");

  TestMockServer server;
  server.Install(easy);
  const proto_fuzzer::ConnectOnlyRunStats stats =
      server.DriveConnectOnlyScenario(easy, scenario);

  Expect(stats.connect_result == CURLE_OK,
         "CONNECT_ONLY easy setup did not complete");
  Expect(stats.send_result == CURLE_OK &&
             stats.sent_bytes == scenario.upload().data().size(),
         "curl_easy_send did not transmit the bounded direct-I/O probe");
  Expect(stats.received_bytes ==
             scenario.connection().initial_response().size(),
         "curl_easy_recv did not consume the preloaded direct-I/O response");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

void TestApiResponseCallbackPausesAndResumes() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("api.test/pause");
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n");
  scenario.mutable_connection()->add_on_readable("paused");
  auto *plan = scenario.mutable_api_plan();
  plan->set_pause_response_once(true);

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "API response-pause test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://api.test/pause");

  TestMockServer server(proto_fuzzer::MultiDrivePolicy::kFromApiPlan);
  server.Install(easy);
  auto lifecycle = std::make_unique<proto_fuzzer::ApiLifecycle>(
      easy, *plan, "http://api.test/pause");
  Expect(server.DriveScenario(easy, scenario) == CURLE_OK,
         "paused API response did not finish after resume");
  Expect(lifecycle->response_pause_returned(),
         "API response callback never returned CURL_WRITEFUNC_PAUSE");
  Expect(lifecycle->response_bytes_received() == 6,
         "paused response bytes were not replayed exactly once");

  curl_easy_cleanup(easy);
  lifecycle.reset();
  connect_to.reset();
}

/// Pausing after the content decoder has already produced output exercises the
/// cw-pause writer that sits in front of content decoding. That writer only
/// sees still-encoded bytes, so a body larger than one 4096-byte cw-pause chunk
/// leaves a remainder to buffer once the callback pauses; the resumed event
/// loop then replays it. The body is a valid gzip stream built from a single
/// stored deflate block, keeping the fixture mostly printable while still
/// exceeding one cw-pause chunk.
void TestApiPausedDecodingBuffersEncodedRemainder() {
  constexpr std::size_t kDecodedBytes = 12288;
  constexpr char kGzipHeader[] = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x04\x03";
  constexpr char kStoredBlock[] = "\x01\x00\x30\xff\xcf";
  constexpr char kGzipTrailer[] = "\xaf\x34\xd7\x86\x00\x30\x00\x00";
  constexpr std::size_t kCompressedBytes =
      sizeof(kGzipHeader) - 1 + sizeof(kStoredBlock) - 1 + kDecodedBytes +
      sizeof(kGzipTrailer) - 1;
  static_assert(kCompressedBytes == 12311,
                "paused decode fixture must stay synchronized");

  std::string compressed;
  compressed.reserve(kCompressedBytes);
  compressed.append(kGzipHeader, sizeof(kGzipHeader) - 1);
  compressed.append(kStoredBlock, sizeof(kStoredBlock) - 1);
  compressed.append(kDecodedBytes, 'A');
  compressed.append(kGzipTrailer, sizeof(kGzipTrailer) - 1);

  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("api.test/pause-buffered");
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " +
      std::to_string(compressed.size()) + "\r\nContent-Encoding: gzip\r\n\r\n" +
      compressed);
  auto *accept = scenario.add_options();
  accept->set_option_id(curl::fuzzer::proto::CURLOPT_ACCEPT_ENCODING);
  accept->set_string_value("gzip");
  auto *plan = scenario.mutable_api_plan();
  plan->set_pause_response_once(true);

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "paused decode test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://api.test/pause-buffered");
  (void)proto_fuzzer::ApplyScenarioOptions(easy, scenario);

  TestMockServer server(proto_fuzzer::MultiDrivePolicy::kFromApiPlan);
  server.Install(easy);
  auto lifecycle = std::make_unique<proto_fuzzer::ApiLifecycle>(
      easy, *plan, "http://api.test/pause-buffered");
  Expect(server.DriveScenario(easy, scenario) == CURLE_OK,
         "paused encoded response did not finish after resume");
  Expect(lifecycle->response_pause_returned(),
         "encoded response callback never returned CURL_WRITEFUNC_PAUSE");
  Expect(lifecycle->response_bytes_received() == kDecodedBytes,
         "buffered encoded remainder was not replayed exactly once");

  curl_easy_cleanup(easy);
  lifecycle.reset();
  connect_to.reset();
}

/// Public API calls fired from inside the response callback must be screened by
/// libcurl's eapi/mapi guards: the non-reentrant entrypoints return a
/// recursive-API-call code without changing transfer state, while the reentrant
/// ones run normally. Every probe is selected so the callback covers the whole
/// typed table in one transfer.
void TestApiReentrancyProbesAreRejectedInsideCallback() {
  constexpr std::size_t kProbeSelectors =
      proto_fuzzer::scenario_limits::kMaxApiReentrantSelectors;

  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("api.test/reentrancy");
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
      "2\r\n\r\nok");
  auto *plan = scenario.mutable_api_plan();
  plan->set_drive_mode(curl::fuzzer::proto::API_DRIVE_MULTI_PERFORM);
  for (std::size_t selector = 0; selector < kProbeSelectors; ++selector) {
    plan->add_reentrant_probe_selectors(static_cast<std::uint32_t>(selector));
  }

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "API reentrancy test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://api.test/reentrancy");

  TestMockServer server;
  server.Install(easy);
  auto lifecycle = std::make_unique<proto_fuzzer::ApiLifecycle>(
      easy, *plan, "http://api.test/reentrancy");
  proto_fuzzer::ApiLifecycle *lifecycle_ptr = lifecycle.get();
  server.SetMultiObserver(
      [lifecycle_ptr](CURLM *multi) { lifecycle_ptr->SetActiveMulti(multi); });

  Expect(server.DriveScenario(easy, scenario) == CURLE_OK,
         "reentrancy scenario did not complete the scripted response");
  Expect(lifecycle->reentrant_probes_run() == kProbeSelectors,
         "response callback did not fire every selected API probe");
  Expect(lifecycle->reentrant_recursive_rejections() >= 1,
         "libcurl did not reject any in-callback API call as recursive");
  Expect(lifecycle->response_bytes_received() == 2,
         "reentrancy probes interfered with body delivery");

  curl_easy_cleanup(easy);
  lifecycle.reset();
  connect_to.reset();
}

/// CURLOPT_CONNECT_ONLY disables curl's own transfer timeout, and value 2 keeps
/// a full request running. Combined with an upload that provokes
/// Expect: 100-continue, that left curl_easy_perform waiting out the entire
/// expect timeout with nothing to bound it. Assert wall-clock as well as
/// content: pre-fix curl does deliver the response, just 65 seconds later.
void TestEasyPerformBoundsConnectOnlyUpload() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("api.test/easy");
  scenario.mutable_connection()->set_initial_response(
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n");
  scenario.mutable_connection()->add_on_readable("ok");
  scenario.mutable_upload()->set_data("body");

  auto *upload = scenario.add_options();
  upload->set_option_id(curl::fuzzer::proto::CURLOPT_UPLOAD);
  upload->set_bool_value(true);
  auto *expect_timeout = scenario.add_options();
  expect_timeout->set_option_id(
      curl::fuzzer::proto::CURLOPT_EXPECT_100_TIMEOUT_MS);
  expect_timeout->set_uint_value(65535);
  auto *connect_only = scenario.add_options();
  connect_only->set_option_id(curl::fuzzer::proto::CURLOPT_CONNECT_ONLY);
  connect_only->set_uint_value(2);

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "connect-only upload test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://api.test/easy");

  std::string response;
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &CollectResponse);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &response);

  TestMockServer server;
  server.Install(easy);
  // Route through the production option path so the CONNECT_ONLY decode is
  // covered too, not just the resulting setopt.
  (void)proto_fuzzer::ApplyScenarioOptions(easy, scenario);

  const auto start = std::chrono::steady_clock::now();
  {
    // Without this owner, NeedsUploadCallbacks is unsatisfied and curl reads
    // the request body from stdin.
    proto_fuzzer::ScenarioRequestData request_data(easy, scenario);
    server.DriveEasyScenario(easy, scenario);
  }
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - start);

  Expect(response == "ok",
         "connect-only upload did not complete the preloaded response");
  Expect(elapsed < std::chrono::milliseconds(2000),
         "CONNECT_ONLY disabled the easy-perform drive's transfer timeout");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

void TestTelnetPreloadsChunksAndNeverReadsStdin() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_TELNET);
  scenario.set_host_path("127.0.0.1/");
  scenario.add_telnet_options("WS=255x65535");

  auto *connection = scenario.mutable_connection();
  // Putting CR-NUL and an IAC negotiation before a separate tail field
  // verifies that the synchronous mock presents one ordered byte stream before
  // curl enters telnet_do(), rather than relying on an outer loop that cannot
  // run then.
  connection->set_initial_response(std::string("banner\r\0", 8) +
                                   std::string("\xff\xfd\x1f", 3));
  connection->add_on_readable("tail\r\n");

  // These knobs are useful for event-driven protocol lanes, but applying
  // either to TELNET can deadlock its blocking send path. Keep them tiny so
  // this test fails by timeout if the TELNET mock ever starts honoring them.
  connection->mutable_backpressure()->set_recv_buf_bytes(1);
  connection->mutable_backpressure()->set_drain_limit(1);

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr, "TELNET test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_TELNET);
  curl_easy_setopt(easy, CURLOPT_URL, "telnet://127.0.0.1/");

  std::string response;
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &CollectResponse);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &response);

  proto_fuzzer::TelnetMockServer server;
  server.Install(easy);
  {
    proto_fuzzer::ScenarioRequestData request_data(easy, scenario);
    // An absent TELNET upload must be an immediate in-memory EOF. Installing
    // the callback even here is what prevents curl from falling back to stdin.
    Expect(request_data.upload_callbacks_installed(),
           "TELNET did not replace stdin with an upload callback");
    Expect(!request_data.upload_state().scripted() &&
               request_data.upload_state().data_size() == 0,
           "absent TELNET upload did not become immediate EOF");
    server.ConfigureRequestData(&request_data);
    server.DriveScenario(easy, scenario);
  }

  Expect(response == "banner\rtail\r\n",
         "TELNET did not flatten chunks or normalize CR-NUL data");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

void TestTelnetMaximumAmplificationCannotBlock() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_TELNET);
  scenario.set_host_path("127.0.0.1/");

  // Two of these variables nearly fill curl's 2048-byte NEW_ENV response;
  // the third reaches the capacity check on every repeated SEND request.
  scenario.add_telnet_options("NEW_ENV=A," + std::string(990, 'a'));
  scenario.add_telnet_options("NEW_ENV=B," + std::string(990, 'b'));
  scenario.add_telnet_options("NEW_ENV=C," + std::string(990, 'c'));

  constexpr char kNewEnvSend[] = "\xff\xfa\x27\x01\xff\xf0";
  std::string peer_response = "x";
  const std::size_t request_count =
      proto_fuzzer::scenario_limits::kMaxTelnetControlBytes / 2;
  for (std::size_t index = 0; index < request_count; ++index) {
    peer_response.append(kNewEnvSend, sizeof(kNewEnvSend) - 1);
  }
  scenario.mutable_connection()->set_initial_response(peer_response);

  // send_telnet_data doubles every IAC, making this the largest upload the
  // TELNET runtime permits between peer drains.
  scenario.mutable_upload()->set_data(std::string(
      proto_fuzzer::scenario_limits::kMaxTelnetUploadBytes, '\xff'));

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "TELNET amplification test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_TELNET);
  curl_easy_setopt(easy, CURLOPT_URL, "telnet://127.0.0.1/");

  std::string response;
  curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, &CollectResponse);
  curl_easy_setopt(easy, CURLOPT_WRITEDATA, &response);

  proto_fuzzer::TelnetMockServer server;
  server.Install(easy);
  {
    proto_fuzzer::ScenarioRequestData request_data(easy, scenario);
    server.ConfigureRequestData(&request_data);
    TelnetDrainCounter counter{&server};
    request_data.SetBeforeUploadReadCallback(&CountTelnetDrain, &counter);
    server.DriveScenario(easy, scenario);

    // Each response is about 1992 bytes. Keep the lower bound independent of
    // curl's exact formatting while proving all repeated large replies ran.
    Expect(counter.bytes >= request_count * 1900,
           "TELNET did not produce every amplified NEW_ENV reply");
    Expect(request_data.upload_state().offset() ==
               proto_fuzzer::scenario_limits::kMaxTelnetUploadBytes,
           "TELNET did not consume the maximum all-IAC upload");
    curl_off_t uploaded = 0;
    Expect(curl_easy_getinfo(easy, CURLINFO_SIZE_UPLOAD_T, &uploaded) ==
                   CURLE_OK &&
               uploaded ==
                   static_cast<curl_off_t>(
                       proto_fuzzer::scenario_limits::kMaxTelnetUploadBytes),
           "TELNET did not finish sending the doubled-IAC upload");
  }

  Expect(response == "x",
         "TELNET amplification controls leaked into response data");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

/// The happy-eyeballs peer must start a second real connect while the first
/// one is still in progress, then let the second listener serve the winner.
/// The first address's accept queue is deliberately full, so this ordering is
/// deterministic rather than dependent on loopback handshake timing.
void TestHappyEyeballsRacesMultipleAddresses() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("resolve.test/happy");
  scenario.set_happy_eyeballs(true);
  scenario.mutable_connection()->add_on_readable(
      "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhappy");

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "happy-eyeballs test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://resolve.test/happy");
  // The resolver lane removes the wildcard override so the structured
  // CURLOPT_RESOLVE entry below is the only routing information.
  curl_easy_setopt(easy, CURLOPT_CONNECT_TO, nullptr);

  proto_fuzzer::HappyEyeballsMockServer server;
  server.Install(easy);
  CURLcode result = CURLE_FAILED_INIT;
  {
    proto_fuzzer::ScenarioRequestData request_data(easy, scenario);
    server.ConfigureRequestData(&request_data);
    result = server.DriveScenario(easy, scenario);
  }

  Expect(result == CURLE_OK,
         "happy-eyeballs race did not complete against the serving listener");
  Expect(server.opened_socket_count() >= 2,
         "happy-eyeballs filter did not start a second in-progress attempt");
  Expect(server.accepted_peer_count() >= 1,
         "happy-eyeballs serving listener accepted no connection");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

/// A redirect must receive subsequent_connections[0] on the second accepted
/// connection, not a repeat of the primary script. Replaying the 302 again
/// would loop until curl's redirect limit instead of completing.
void TestHappyEyeballsAdvancesSubsequentScripts() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("resolve.test/happy");
  scenario.set_happy_eyeballs(true);
  scenario.mutable_connection()->add_on_readable(
      "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n"
      "Connection: close\r\n\r\n");
  scenario.add_subsequent_connections()->add_on_readable(
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "happy-eyeballs redirect test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTP);
  curl_easy_setopt(easy, CURLOPT_URL, "http://resolve.test/happy");
  curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(easy, CURLOPT_CONNECT_TO, nullptr);

  proto_fuzzer::HappyEyeballsMockServer server;
  server.Install(easy);
  CURLcode result = CURLE_FAILED_INIT;
  {
    proto_fuzzer::ScenarioRequestData request_data(easy, scenario);
    server.ConfigureRequestData(&request_data);
    result = server.DriveScenario(easy, scenario);
  }

  Expect(result == CURLE_OK,
         "redirect did not complete against subsequent_connections[0]");
  // Exactly two accepted connections: the 302 then the followed 200. The old
  // script-window bug replayed the 302 for the first six accepts, producing a
  // seven-connection redirect chain that still reached CURLE_OK, so ">= 2"
  // would not catch the regression.
  Expect(server.accepted_peer_count() == 2,
         "redirect accepted the wrong number of serving connections");

  curl_easy_cleanup(easy);
  connect_to.reset();
}

/// The timing lane folds the mail/MQTT TLS schemes onto HTTP because their
/// plaintext peers have no presence in kProtocolCoverage mode. Verify the
/// runner then actually reaches curl instead of bailing on a null peer.
void TestTimingLaneReachesCurlForPeerlessSchemes() {
  for (const auto scheme :
       {curl::fuzzer::proto::SCHEME_SMTPS, curl::fuzzer::proto::SCHEME_IMAPS,
        curl::fuzzer::proto::SCHEME_POP3S, curl::fuzzer::proto::SCHEME_MQTTS}) {
    Scenario scenario;
    scenario.set_scheme(scheme);
    scenario.set_host_path("timing.test/path");
    scenario.mutable_connection()->add_on_readable(
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    proto_fuzzer::NormalizeScenarioForTarget(
        &scenario, proto_fuzzer::TargetProfile::kTiming);
    Expect(scenario.scheme() == curl::fuzzer::proto::SCHEME_HTTP,
           "timing policy left a peerless scheme in place");

    proto_fuzzer::CurlSlistPtr connect_to;
    proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
    Expect(easy != nullptr, "timing reachability test could not allocate easy");
    connect_to = proto_fuzzer::ApplyBaselineOptions(
        easy.get(), curl::fuzzer::proto::SCHEME_HTTP);
    (void)curl_easy_setopt(easy.get(), CURLOPT_URL, "http://timing.test/path");
    RequestCapturingServer server;
    server.Install(easy.get());
    (void)server.DriveScenario(easy.get(), scenario);
    Expect(!server.request().empty(),
           "timing lane did not reach curl after folding a peerless scheme");
    easy.reset();
  }
}

/// A mutable IPFS/IPNS suffix may end in "/../..". curl's tool_ipfs.c
/// normalizes the user path before prepending "/ipfs/<cid>", so the gateway
/// namespace survives; mirror that ordering and assert the actual request
/// line, not just the policy output.
void TestIpfsGatewayPreservesNamespaceUnderDotSegments() {
  constexpr const char *kCid =
      "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
  const std::string url = proto_fuzzer::BuildIpfsGatewayUrl(
      curl::fuzzer::proto::SCHEME_IPFS, std::string(kCid) + "/../../evil");
  Expect(url == std::string("http://127.0.1.127:8080/ipfs/") + kCid + "/evil",
         "IPFS gateway rewrite let dot segments climb out of the CID "
         "namespace");

  proto_fuzzer::CurlSlistPtr connect_to;
  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr, "IPFS gateway test could not allocate easy");
  connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy.get(), curl::fuzzer::proto::SCHEME_HTTP);
  (void)curl_easy_setopt(easy.get(), CURLOPT_URL, url.c_str());
  RequestCapturingServer server;
  server.Install(easy.get());
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTP);
  scenario.set_host_path("127.0.1.127:8080/ipfs/" + std::string(kCid) +
                         "/evil");
  scenario.mutable_connection()->add_on_readable(
      "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
  (void)server.DriveScenario(easy.get(), scenario);
  Expect(server.request().find("GET /ipfs/" + std::string(kCid) + "/evil") !=
             std::string::npos,
         "IPFS transcript lost the gateway namespace under dot segments");
  easy.reset();
}

#if defined(PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
struct DohHttpsRrRunResult {
  CURLcode code = CURLE_FAILED_INIT;
  std::size_t doh_request_count = 0;
  std::size_t httpsrr_answer_count = 0;
  std::size_t doh_tls_handshake_count = 0;
  std::string doh_url;
  std::string doh_tls_alpn;
  std::string trace;
  std::string negotiated_alpn;
  std::string custom_stderr;
  bool tls_path_fixture_ready = false;
  std::size_t internal_ssl_ctx_callback_count = 0;
};

/// Drive the resolver lane's complete DoH, TLS, and HTTP/2 exchange.
/// @param request_ech Whether ECH should obtain its configuration from the
///        HTTPS record after the outer TLS filter has been constructed.
/// @param transport_mode Plain HTTP or verified HTTPS for internal probes.
/// @param response_mode Terminal returned after one complete DoH request.
/// @param option_probe_mode Closed inherited-option fixture to install.
DohHttpsRrRunResult RunDohHttpsRrScenario(
    bool request_ech,
    curl::fuzzer::proto::DohTransportMode transport_mode =
        curl::fuzzer::proto::DOH_TRANSPORT_HTTP,
    curl::fuzzer::proto::DohResponseMode response_mode =
        curl::fuzzer::proto::DOH_RESPONSE_MODE_NORMAL,
    curl::fuzzer::proto::DohOptionProbeMode option_probe_mode =
        curl::fuzzer::proto::DOH_OPTION_PROBE_DEFAULT) {
  proto_fuzzer::ScopedTraceReset trace_reset;

  // Component trace levels default to NONE. The ordinary case observes only
  // HTTPS-connect's ALPN source; the ECH case also observes the nested SSL
  // filter whose pending-record branch is the regression target.
  (void)curl_global_trace(
      response_mode == curl::fuzzer::proto::DOH_RESPONSE_MODE_TRANSPORT_ERROR ||
              option_probe_mode ==
                  curl::fuzzer::proto::DOH_OPTION_PROBE_CUSTOM_STDERR
          ? "+DOH"
          : (request_ech ? "all" : "+HTTPS-CONNECT"));

  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTPS);
  scenario.set_host_path(request_ech ? "tls.test/doh-httpsrr-ech"
                                     : "tls.test/doh-httpsrr");
  scenario.mutable_doh()->set_response_mode(response_mode);
  scenario.mutable_doh()->set_transport_mode(transport_mode);
  scenario.mutable_doh()->set_option_probe_mode(option_probe_mode);
  if (request_ech) {
    auto *ech = scenario.add_options();
    ech->set_option_id(curl::fuzzer::proto::CURLOPT_ECH);
    ech->set_string_value("true");
  }
  auto *http_version = scenario.add_options();
  http_version->set_option_id(curl::fuzzer::proto::CURLOPT_HTTP_VERSION);
  http_version->set_uint_value(CURL_HTTP_VERSION_1_1);

  auto *wait = scenario.mutable_http2_plan()->add_actions()->mutable_wait();
  wait->set_event(curl::fuzzer::proto::HTTP2_CLIENT_EVENT_HEADERS);
  wait->mutable_stream()->set_request_index(0);
  wait->set_count(1);
  auto *headers =
      scenario.mutable_http2_plan()->add_actions()->mutable_headers();
  headers->mutable_stream()->set_request_index(0);
  headers->set_status_code(200);
  auto *data = scenario.mutable_http2_plan()->add_actions()->mutable_data();
  data->mutable_stream()->set_request_index(0);
  data->set_data("OK");
  data->set_end_stream(true);

  CURL *easy = curl_easy_init();
  Expect(easy != nullptr,
         "DoH HTTPS-RR test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy, curl::fuzzer::proto::SCHEME_HTTPS);
  // Several DoH TLS probes precede the outer H2 transfer.
  (void)curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, kTlsIntegrationTimeoutMs);
  (void)curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS,
                         kTlsIntegrationTimeoutMs);
  const std::string url = "https://" + scenario.host_path();
  curl_easy_setopt(easy, CURLOPT_URL, url.c_str());
  // The resolver lane removes the wildcard override so curl must resolve the
  // origin through CURLOPT_DOH_URL below.
  curl_easy_setopt(easy, CURLOPT_CONNECT_TO, nullptr);

  TraceCapture trace;
  curl_easy_setopt(easy, CURLOPT_VERBOSE, 1L);
  if (option_probe_mode !=
      curl::fuzzer::proto::DOH_OPTION_PROBE_CUSTOM_STDERR) {
    curl_easy_setopt(easy, CURLOPT_DEBUGFUNCTION, &CaptureTrace);
    curl_easy_setopt(easy, CURLOPT_DEBUGDATA, &trace);
  }

  proto_fuzzer::DohHttpsRrMockServer server(scenario);
  server.Install(easy);
  Expect(!server.doh_url().empty(),
         "DoH responder did not publish a loopback URL");
  Expect(proto_fuzzer::ApplyScenarioOptions(easy, scenario) ==
             (request_ech ? 2U : 1U),
         "DoH test did not apply its retained options");

  DohHttpsRrRunResult result;
  {
    proto_fuzzer::ScenarioRequestData request_data(easy, scenario, false);
    server.ConfigureRequestData(&request_data);
    result.code = server.DriveScenario(easy, scenario);
  }
  result.doh_request_count = server.doh_request_count();
  result.httpsrr_answer_count = server.httpsrr_answer_count();
  result.doh_tls_handshake_count = server.doh_tls_handshake_count();
  result.doh_url = server.doh_url();
  result.doh_tls_alpn = server.doh_tls_alpn();
  result.trace = trace.text;
  result.negotiated_alpn = server.negotiated_alpn();
  result.custom_stderr = server.custom_stderr_contents();
  result.tls_path_fixture_ready = server.tls_path_fixture_ready();
  result.internal_ssl_ctx_callback_count =
      server.internal_ssl_ctx_callback_count();

  curl_easy_cleanup(easy);
  connect_to.reset();
  return result;
}

/// The ordinary HTTPS-RR response must remain immediate so the
/// HTTPS-connect filter selects h2 from DNS rather than configured defaults.
void TestDohHttpsRrDrivesAlpnSelection() {
  const DohHttpsRrRunResult result = RunDohHttpsRrScenario(false);
  Expect(result.code == CURLE_OK && result.httpsrr_answer_count != 0,
         "HTTPS transfer did not complete through the DoH responder");
  Expect(result.trace.find("1st attempt uses h2 from HTTPS-RR") !=
             std::string::npos,
         "HTTPS-RR did not drive the filter's first ALPN selection");
  Expect(result.negotiated_alpn == "h2",
         "the selected ALPN did not reach the TLS peer's handshake");
  Expect(result.doh_url.rfind("http://127.0.0.1:", 0) == 0 &&
             result.doh_tls_handshake_count == 0,
         "legacy DoH mode did not retain its plaintext listener");
}

/// The HTTPS transport must complete a separately observed HTTP/1.1 TLS
/// handshake before its HTTPS-RR answer selects h2 for the outer transfer.
void TestDohHttpsTransportCompletesVerifiedExchange() {
  const DohHttpsRrRunResult result =
      RunDohHttpsRrScenario(false, curl::fuzzer::proto::DOH_TRANSPORT_HTTPS);
  Expect(result.code == CURLE_OK && result.doh_request_count != 0 &&
             result.httpsrr_answer_count != 0,
         "HTTPS DoH transport did not complete the outer transfer");
  Expect(result.doh_url.rfind("https://127.0.0.1:", 0) == 0 &&
             result.doh_tls_handshake_count != 0 &&
             result.doh_tls_alpn == "http/1.1",
         "HTTPS DoH endpoint did not negotiate its owned HTTP/1.1 TLS peer");
  Expect(result.negotiated_alpn == "h2",
         "HTTPS DoH transport changed the outer origin's selected ALPN");
}

/// Closing only after the verified endpoint receives a complete request must
/// reach curl's DoH transfer-result terminal, not its HTTP-status or decoder
/// terminals.
void TestDohHttpsTransportErrorFollowsCompleteRequest() {
  const DohHttpsRrRunResult result = RunDohHttpsRrScenario(
      false, curl::fuzzer::proto::DOH_TRANSPORT_HTTPS,
      curl::fuzzer::proto::DOH_RESPONSE_MODE_TRANSPORT_ERROR);
  Expect(result.code == CURLE_COULDNT_RESOLVE_HOST,
         "HTTPS DoH transport error did not fail name resolution");
  Expect(
      result.doh_request_count != 0 && result.doh_tls_handshake_count != 0 &&
          result.httpsrr_answer_count == 0,
      "HTTPS DoH transport error occurred before a complete verified request");
}

/// A non-global diagnostic stream must propagate to curl-created DoH handles,
/// where the internal HTTP request is emitted by the default verbose callback.
void TestDohCustomStderrReachesInternalHandle() {
  const DohHttpsRrRunResult result = RunDohHttpsRrScenario(
      false, curl::fuzzer::proto::DOH_TRANSPORT_HTTPS,
      curl::fuzzer::proto::DOH_RESPONSE_MODE_NORMAL,
      curl::fuzzer::proto::DOH_OPTION_PROBE_CUSTOM_STDERR);
  Expect(result.code == CURLE_OK && result.doh_request_count != 0 &&
             result.doh_tls_handshake_count != 0,
         "custom-stderr DoH probe did not complete its HTTPS exchange");
  Expect(result.custom_stderr.find("POST /dns-query") != std::string::npos,
         "curl-created DoH handle did not use the inherited stderr stream");
}

/// Owned procfs paths reach every inherited TLS pathname setter before the
/// deliberately non-directory CAPATH and non-CRL bytes reject TLS setup.
void TestDohTlsPathFixturesReachInternalHandle() {
  const DohHttpsRrRunResult result =
      RunDohHttpsRrScenario(false, curl::fuzzer::proto::DOH_TRANSPORT_HTTPS,
                            curl::fuzzer::proto::DOH_RESPONSE_MODE_NORMAL,
                            curl::fuzzer::proto::DOH_OPTION_PROBE_TLS_PATHS);
  Expect(result.tls_path_fixture_ready,
         "DoH TLS pathname fixture was not prepared");
  Expect(result.code == CURLE_COULDNT_RESOLVE_HOST &&
             result.doh_request_count == 0 &&
             result.doh_tls_handshake_count == 0,
         "DoH TLS pathname probe escaped its bounded setup failure");
}

// GnuTLS deliberately does not advertise libcurl's SSL_CTX callback support.
#ifndef CURL_FUZZER_EXPECT_GNUTLS
/// The callback data identifies callbacks from internal DoH handles without
/// relying on a fixed number of A, AAAA, or HTTPS probe connections.
void TestDohSslCtxCallbackReachesInternalHandle() {
  const DohHttpsRrRunResult result =
      RunDohHttpsRrScenario(false, curl::fuzzer::proto::DOH_TRANSPORT_HTTPS,
                            curl::fuzzer::proto::DOH_RESPONSE_MODE_NORMAL,
                            curl::fuzzer::proto::DOH_OPTION_PROBE_SSL_CTX);
  Expect(result.code == CURLE_OK && result.doh_request_count != 0,
         "SSL_CTX DoH probe did not complete its HTTPS exchange");
  Expect(result.internal_ssl_ctx_callback_count != 0,
         "SSL_CTX callback/data did not reach a curl-created DoH handle");
}
#endif

/// ECH without an explicit config asks the TLS backend for the HTTPS record.
/// The responder delays that record by one deterministic drive turn so the
/// backend reaches its pending state, then releases it to complete normally.
#if defined(CURL_FUZZER_HAS_ECH) && !defined(OPENSSL_NO_ECH)
void TestDohHttpsRrDelaysEchUntilRecordArrives() {
  // curl's DNS filter also waits briefly for HTTPS service information. Make
  // its debug-only delay expire immediately so the TLS filter sees the record
  // pending, without introducing a wall-clock wait into this test.
  const char *const old_delay = std::getenv("CURL_DBG_HE_AAAA_AWAIT_MS");
  const bool had_delay = old_delay != nullptr;
  const std::string saved_delay = had_delay ? old_delay : "";
  Expect(setenv("CURL_DBG_HE_AAAA_AWAIT_MS", "0", 1) == 0,
         "could not override the DNS resolution delay");
  const DohHttpsRrRunResult result = RunDohHttpsRrScenario(true);
  if (had_delay) {
    (void)setenv("CURL_DBG_HE_AAAA_AWAIT_MS", saved_delay.c_str(), 1);
  } else {
    (void)unsetenv("CURL_DBG_HE_AAAA_AWAIT_MS");
  }

  Expect(result.code == CURLE_OK && result.httpsrr_answer_count != 0,
         "ECH transfer did not complete after its deferred HTTPS record");
  Expect(result.trace.find("need HTTPS-RR, delaying connect") !=
             std::string::npos,
         "TLS setup did not wait for the pending HTTPS resource record");
  Expect(result.negotiated_alpn == "h2",
         "deferred HTTPS record changed the negotiated protocol");
}
#endif

/// A complete loopback HTTP response carrying malformed DNS bytes must reach
/// curl's DoH decoder and fail there. This distinguishes typed DoH diagnostics
/// from listener/setup errors and native-resolver fallback.
void TestDohMalformedAnswerReachesDecoder() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTPS);
  scenario.set_host_path("tls.test/doh-error");
  scenario.mutable_doh()->set_response_mode(
      curl::fuzzer::proto::DOH_RESPONSE_MODE_MALFORMED_DNS);

  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr,
         "DoH malformed-answer test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to;
  connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy.get(), curl::fuzzer::proto::SCHEME_HTTPS);
  (void)curl_easy_setopt(easy.get(), CURLOPT_URL, "https://tls.test/doh-error");
  (void)curl_easy_setopt(easy.get(), CURLOPT_CONNECT_TO, nullptr);

  proto_fuzzer::DohHttpsRrMockServer server(scenario);
  server.Install(easy.get());
  proto_fuzzer::ScenarioRequestData request_data(easy.get(), scenario, false);
  server.ConfigureRequestData(&request_data);

  const CURLcode result = server.DriveScenario(easy.get(), scenario);
  Expect(result == CURLE_COULDNT_RESOLVE_HOST,
         "malformed DoH answer did not fail in name resolution");
  Expect(server.doh_request_count() != 0,
         "malformed DoH test served no complete probe");
  Expect(server.httpsrr_answer_count() == 0,
         "malformed DoH test recorded a valid HTTPS-RR answer");
}

/// A non-success response from the owned listener must fail at curl's DoH
/// HTTP-status gate before the empty body reaches its DNS decoder.
void TestDohHttpStatusErrorPrecedesDecoder() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTPS);
  scenario.set_host_path("tls.test/doh-http-error");
  scenario.mutable_doh()->set_response_mode(
      curl::fuzzer::proto::DOH_RESPONSE_MODE_HTTP_ERROR);

  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr,
         "DoH HTTP-error test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to;
  connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy.get(), curl::fuzzer::proto::SCHEME_HTTPS);
  (void)curl_easy_setopt(easy.get(), CURLOPT_URL,
                         "https://tls.test/doh-http-error");
  (void)curl_easy_setopt(easy.get(), CURLOPT_CONNECT_TO, nullptr);

  proto_fuzzer::DohHttpsRrMockServer server(scenario);
  server.Install(easy.get());
  proto_fuzzer::ScenarioRequestData request_data(easy.get(), scenario, false);
  server.ConfigureRequestData(&request_data);

  const CURLcode result = server.DriveScenario(easy.get(), scenario);
  Expect(result == CURLE_COULDNT_RESOLVE_HOST,
         "DoH HTTP error did not fail name resolution");
  Expect(server.doh_request_count() != 0,
         "DoH HTTP-error test served no complete probe");
  Expect(server.httpsrr_answer_count() == 0,
         "DoH HTTP error recorded a valid HTTPS-RR answer");
}

/// A partial local-DoH setup must not perform the outer transfer. Otherwise an
/// unset CURLOPT_DOH_URL silently selects the process's native resolver before
/// the mock's socket callback gets a chance to confine the connection.
void TestDohHttpsRrSetupFailureDoesNotDriveCurl() {
  Scenario scenario;
  scenario.set_scheme(curl::fuzzer::proto::SCHEME_HTTPS);
  scenario.set_host_path("localhost/doh-setup-failure");
  scenario.mutable_doh()->set_response_mode(
      curl::fuzzer::proto::DOH_RESPONSE_MODE_NORMAL);

  proto_fuzzer::CurlEasyPtr easy(curl_easy_init());
  Expect(easy != nullptr,
         "DoH setup-failure test could not allocate an easy handle");
  proto_fuzzer::CurlSlistPtr connect_to;
  connect_to = proto_fuzzer::ApplyBaselineOptions(
      easy.get(), curl::fuzzer::proto::SCHEME_HTTPS);
  (void)curl_easy_setopt(easy.get(), CURLOPT_URL,
                         "https://localhost/doh-setup-failure");
  (void)curl_easy_setopt(easy.get(), CURLOPT_CONNECT_TO, nullptr);

  FailingDohHttpsRrMockServer server(scenario);
  server.Install(easy.get());
  proto_fuzzer::ScenarioRequestData request_data(easy.get(), scenario, false);
  server.ConfigureRequestData(&request_data);

  Expect(server.DriveScenario(easy.get(), scenario) == CURLE_FAILED_INIT,
         "DoH setup failure entered libcurl's resolver path");
  Expect(server.connection() == nullptr,
         "DoH setup failure opened the outer mock transport");
}
#endif

} // namespace

int main() {
  proto_fuzzer::CurlGlobalLifecycle curl_lifecycle;
  Expect(curl_lifecycle.initialized() &&
             proto_fuzzer::allocation_fault_injection::InitializeCurl(),
         "mock-server tests could not install allocation callbacks");
  TestAllocationFailureReachesHttpParser();
  TestPop3StartTlsArmsAdjacentFilterFailure();
  TestFtpAuthTlsArmsAdjacentFilterFailure();
  TestCopyPostFieldsSuppressesAllocationFailures();
  TestStreamSocketDispositionIsExplicit();
  TestHttpUploadTrailerSeedWritesFinalChunk();
  TestRequestHeadersDetachBeforeHandleReuse();
  TestFollowOnScriptsAndOldConnectionLifetime();
  TestConnectionBudgetIncludesPrimarySocket();
  TestRawChunksPrecedeFramesWithinSharedBudget();
  TestEachBorrowedConnectionKeepsItsBackpressure();
  TestClosedPeerIsAnOrdinaryWriteFailure();
  TestManualWebSocketDriveUsesBoundedLastOption();
  TestBrotliResponseExpandsAcrossWriteBufferBoundary();
  TestH2cUpgradeTransitionsToHttp2();
  TestCallbackMimeSeedFailsSecondSameEasyRewind();
  TestBearerChallengeSelectsAndRetriesAuthentication();
  TestRedirectPrunesDeadReusableConnection();
  TestMimeRedirectRewindsCompletedBody();
  TestAwsSigV4SeedsEmitVerifiedTranscripts();
#if defined(PROTO_FUZZER_HAS_TLS_MOCK_SERVER)
  TestTlsWebSocketCompletesStreamingExchange();
  TestTlsWebSocketFlushesFinalManualFrame();
  TestDohHttpsRrDrivesAlpnSelection();
  TestDohHttpsTransportCompletesVerifiedExchange();
  TestDohHttpsTransportErrorFollowsCompleteRequest();
  TestDohCustomStderrReachesInternalHandle();
  TestDohTlsPathFixturesReachInternalHandle();
#ifndef CURL_FUZZER_EXPECT_GNUTLS
  TestDohSslCtxCallbackReachesInternalHandle();
#endif
#if defined(CURL_FUZZER_HAS_ECH) && !defined(OPENSSL_NO_ECH)
  TestDohHttpsRrDelaysEchUntilRecordArrives();
#endif
  TestDohMalformedAnswerReachesDecoder();
  TestDohHttpStatusErrorPrecedesDecoder();
  TestDohHttpsRrSetupFailureDoesNotDriveCurl();
#ifdef CURL_FUZZER_HAS_HTTPSIG
  TestHttpsigAlgorithmsEmitSignatureHeaders();
#endif
  TestTlsServerCompletesVerifiedTransfer();
  TestTlsHostnameMismatchIsRejected();
#ifdef CURL_FUZZER_HAS_CERTINFO_ALL_KEY_TYPES
  TestTlsAllKeyTypesReachCertificateInfo();
#endif
  TestTls12OptionsForceNegotiatedVersion();
  TestTlsPublicKeyPins();
  TestTlsOpenSslCloseNotifyProfile();
  TestTlsOpenSslHelloRequestProfile();
  TestTlsClientCredentialPemCompletesVerifiedTransfer();
#if !defined(CURL_FUZZER_EXPECT_GNUTLS) && !defined(CURL_FUZZER_EXPECT_MBEDTLS)
  TestTlsClientCredentialProfilesFailInsideOwnedInputs();
#endif
#if !defined(CURL_FUZZER_EXPECT_MBEDTLS)
  TestTlsCertificateStatusRequestRejectsMissingStaple();
  TestTlsGoodOcspStapleCompletesTransfer();
  TestTlsSha256OcspCertIdProfile();
  TestTlsInvalidOcspStapleProfilesAreRejected();
#endif
  TestTlsRedirectReusesSession();
  TestFreshTlsSessionCacheReplay();
  TestTlsEarlyDataPolicyUsesBoundedLastOption();
  TestTls13EarlyDataIsRejectedAndReplayed();
  TestTlsWriteRetryKeepsItsOriginalBoundary();
#if defined(CURL_FUZZER_HAS_ECH) && !defined(OPENSSL_NO_ECH)
  TestTlsEchCompletesEncryptedClientHello();
#endif
  TestH2ProxyCarriesAnHttpOriginResponse();
  TestH2ForwardProxyConvertsAbsoluteFormRequest();
  TestHttp1ProxyConsumesChunkedAuthenticationResponse();
  TestHttp1ProxyAddsPreemptiveAuthorizationHeader();
#endif
  TestTransferSessionRejectsUnsafeReconfiguration();
  TestTransferSessionPreparesAnonymousFileSource();
  TestTransferSessionCleansIncompleteSharedTransfers();
#if defined(PROTO_FUZZER_API_COVERAGE_PROBES)
  // The compatibility probes must leave the process-wide curl runtime usable
  // by the API lane. Calling twice also exercises the process-once guard before
  // the ordinary socket-action scenario below.
  proto_fuzzer::RunApiCoverageProbesOnce();
  proto_fuzzer::RunApiCoverageProbesOnce();
#endif
  TestApiLifecycleCompletesSocketActionTransfer();
  TestEasyPerformPreloadsIncrementalResponse();
  TestEasyEventsPreloadsIncrementalResponse();
  TestConnectOnlyExercisesDirectIo();
  TestApiResponseCallbackPausesAndResumes();
  TestApiPausedDecodingBuffersEncodedRemainder();
  TestApiReentrancyProbesAreRejectedInsideCallback();
  TestEasyPerformBoundsConnectOnlyUpload();
  TestTelnetPreloadsChunksAndNeverReadsStdin();
  TestTelnetMaximumAmplificationCannotBlock();
  TestHappyEyeballsRacesMultipleAddresses();
  TestHappyEyeballsAdvancesSubsequentScripts();
  TestTimingLaneReachesCurlForPeerlessSchemes();
  TestIpfsGatewayPreservesNamespaceUnderDotSegments();
  return 0;
}
