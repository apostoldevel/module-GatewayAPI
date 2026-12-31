#pragma once

// GatewayAPI — an API gateway in front of out-of-process API modules. The
// protocol, the states, the headers and the mirror are specified in README.md;
// the comments below refer to its sections.
//
// Two planes. The CONTROL plane and the in-memory routing table (README
// § Control plane, § Routing table): API modules connect over WebSocket to
// /gateway/{module}/{instance}, register, send heartbeats and status; the
// worker holding the socket keeps the instance in its table and drives
// ready/suspect/draining/overloaded/offline by the clock.
//
// The DATA plane (/api/v2/* → HttpProxy, README § Data plane) is the
// AppServer execute() seam: this module IS an AppServer that keeps check_auth
// and the cookie token refresh and overrides execute() — the request goes to
// a module instance over HttpProxy instead of daemon.fetch. The MIRROR
// (README § Mirror): the worker that owns an instance's socket writes
// gateway.node on every transition and `seen` once per interval; every worker
// LISTENs `gateway` and keeps the other workers' instances in its table as
// source=mirror, re-reads the whole table every reload_interval and sweeps
// rows nobody has touched for (offline_after + 1) intervals. Memory is the
// truth for own sockets even when the database is not there.
//
// The frame protocol is WebSocketAPI's {t,u,a,p,c,m} (module-WebSocketAPI,
// README § RPC Protocol). Only t=2/3/4 are used on this channel; the socket
// is authorised by the handshake header (Bearer service token of the
// configured audience), never by an OPEN frame.

#include "../AppServer/AppServer.hpp"

#include "apostol/http_proxy.hpp"
#include "apostol/pg.hpp"
#include "apostol/service_token.hpp"
#include "apostol/websocket.hpp"

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

namespace apostol {

class Application;
class EventLoop;

class GatewayAPI final : public AppServer
{
public:
    explicit GatewayAPI(Application& app);

    std::string_view name() const override { return "GatewayAPI"; }
    bool enabled() const override { return enabled_; }
    bool check_location(const HttpRequest& req) const override;
    void heartbeat(std::chrono::system_clock::time_point now) override;
    /// Drops the HttpProxy objects while the EventLoop is still alive. Not for
    /// ~HttpProxy — it never touches the loop — but for the in-flight forwards
    /// it owns: ~ForwardCtx → ~TcpClient cancels its timers and removes its fd
    /// from the loop, and modules are destroyed with the Application, after
    /// the loop (a local of *_run) is gone — measured as a SIGSEGV on SIGTERM
    /// after data-plane traffic.
    void on_stop() override;

    /// True if @p req is a WebSocket upgrade for this module's control_path.
    /// The application's ws_handler asks this before handing an upgrade to
    /// WebSocketAPI (README § Installation).
    bool owns_ws_upgrade(const HttpRequest& req) const;

    /// The pre-upgrade filter (Application::set_ws_upgrade_filter): the HTTP
    /// refusal — 404 unknown control path, 401 token-invalid or token-expired
    /// as problem+json — BEFORE the 101. Returns true to let the
    /// upgrade through. Called from the filter lambda the application installs
    /// (README § Installation).
    bool ws_upgrade_allowed(const HttpRequest& req, HttpResponse& resp) const;
    /// The one predicate behind both: "" when the handshake may proceed, else
    /// not-found | bad-request | no-credentials | unauthorized | expired
    /// (README § Handshake).
    std::string handshake_refusal(const HttpRequest& req, std::string& module, std::string& instance) const;

    /// Called from the application's ws_handler lambda, after the 101. The
    /// checks of ws_upgrade_allowed() run again here as the fallback for a
    /// build without the filter: a refusal at this point is a close 1008 with
    /// the reason in the close payload.
    void on_ws_upgrade(EventLoop& loop, WsConnection ws, const HttpRequest& req);

    // ── Routing table (README § Routing table) ─────────────────────────────

    enum class Source { socket, mirror };

    struct Instance
    {
        std::string module;
        std::string instance;
        std::string version;
        std::string build;
        std::string address;     // "ipv4:port" as registered
        std::string host;        // ipv4 literal
        uint16_t    port{0};
        std::vector<std::string> prefixes;
        int         capacity{0};
        std::string state{"ready"};   // ready | draining | overloaded | suspect | offline
        bool        announced_overloaded{false};   // the module's last /status on this socket: what a heartbeat returns `suspect` to
        int         reported_in_flight{0};
        double      load{0.0};
        int         in_flight{0};     // local counter of THIS worker (data plane)
        int         conn_errors{0};   // consecutive connect failures (passive check)
        std::chrono::system_clock::time_point registered;
        std::chrono::system_clock::time_point last_heartbeat;
        // Who holds the socket: the pair (node, pid) of that worker (README
        // § Identity). owner_node empty — the row's `node` is NULL, written by
        // a binary that does not know the column: never this worker's.
        std::string owner_node;
        int         owner_worker{0};
        Source      source{Source::socket};
        // mirror_seq_ of this worker's last write of the row — any (upsert or
        // state) and the last upsert: a reload snapshot older than it predates
        // a write still in the queue. Only an upsert rewrites the whole row.
        mutable std::uint64_t written{0};
        mutable std::uint64_t upserted{0};
    };

protected:
    void init_methods() override;

    /// The AppServer seam: authorisation settled by AppServer::do_fetch, the
    /// request goes to a module instance over HttpProxy (README § Data plane)
    /// instead of daemon.fetch.
    void execute(const HttpRequest& req, std::shared_ptr<HttpConnection> conn,
                 const ExecContext& ctx, std::string_view method,
                 const std::string& payload, const ResultShaping& shaping) override;

    /// Every refusal AppServer produces itself — check_auth synchronously, the
    /// refresh callback asynchronously — as the gateway's problem+json (README
    /// § Errors): invalid → 401 token-invalid, expired / database-401 → 401
    /// token-expired, the rest by status (refresh_failed is no longer produced
    /// by AppServer and still maps to token-expired for overrides).
    void reply_refused(HttpResponse& resp, const Refusal& refusal) override;

    /// The module path that ends the session of its Bearer, or a sign-out
    /// served as an API v1 route.
    bool is_sign_out(std::string_view method, std::string_view path) const override;

    /// False for a request that carries a credential cookie and whose Origin
    /// (or, without one, Referer) is not allowed to act with credentials.
    bool sign_out_allowed(const HttpRequest& req) const;

private:
    // ── One WebSocket connection = one node ────────────────────────────────

    /// What a command to a module came to: 200 with the module's CALLRESULT
    /// payload, or a problem (502 its CALLERROR or a lost socket, 504 no
    /// answer). One shape for both ways back — straight to the HTTP caller,
    /// or over `gateway_cmd` to the worker that relayed the command.
    struct Answer
    {
        int            status{200};
        nlohmann::json body;                  // status 200
        std::string    slug, title, detail;   // otherwise
    };
    using AnswerFn = std::function<void(const Answer&)>;

    struct PendingCall
    {
        std::string action;
        std::chrono::system_clock::time_point sent;
        // Whoever waits for the module's answer (POST /gateway/…/ping etc.):
        // empty for the gateway's own CALLs.
        AnswerFn answer;
    };

    struct Node
    {
        std::shared_ptr<WsConnection> ws;
        std::string module;
        std::string instance;
        std::string peer_ip;
        bool        registered{false};
        bool        closing{false};
        std::chrono::system_clock::time_point connected;
        std::chrono::system_clock::time_point close_deadline;   // valid while closing
        std::map<std::string, PendingCall> pending;   // our CALLs to the module, by u
    };

    // ── HTTP (GET /gateway/list, POST /gateway/{m}/{i}/{ping|drain|reload}) ──
    //
    // A command is executed by the worker holding the socket. One that lands
    // elsewhere is relayed over NOTIFY `gateway_cmd` (README § Commands across
    // workers): signed with a key of the audience secret, since the channel is
    // open to any role with CONNECT, carrying a deadline and an id; the
    // holder answers on the same channel and the relaying worker matches the
    // answer by the id.

    void do_get(const HttpRequest& req, HttpResponse& resp);
    void do_post(const HttpRequest& req, HttpResponse& resp);
    void do_put(const HttpRequest& req, HttpResponse& resp)    { data_plane(req, resp, "PUT"); }
    void do_patch(const HttpRequest& req, HttpResponse& resp)  { data_plane(req, resp, "PATCH"); }
    void do_delete(const HttpRequest& req, HttpResponse& resp) { data_plane(req, resp, "DELETE"); }

    /// /api/v2/*: AppServer::do_fetch (check_auth, refresh) → execute(). A
    /// synchronous 401/403 from check_auth is rewritten to problem+json.
    void data_plane(const HttpRequest& req, HttpResponse& resp, std::string_view method);
    bool is_data_path(std::string_view path) const;

    // ── Data plane: forward, retry, passive check (README § Data plane) ─────

    struct Upstream
    {
        std::unique_ptr<HttpProxy> proxy;
        int in_flight{0};
    };
    Upstream& upstream_for(const Instance& inst);
    void forward_to(Instance& inst, HttpRequest up, std::shared_ptr<HttpConnection> conn,
                    const ExecContext& ctx, bool service_guest, std::string request_id, int attempt);
    /// A sign-out with an access token: without one a module has no session to
    /// close, and the request does not take a waiting place.
    static bool may_repeat(const ExecContext& ctx);
    /// No instance can take the request: 503, or 404 when no prefix covers the
    /// path. A sign-out waits for an instance first.
    void no_instance(std::shared_ptr<const HttpRequest> up, std::shared_ptr<HttpConnection> conn,
                     const ExecContext& ctx, std::string request_id, bool covered);
    /// Sends a waiting sign-out again; with no instance ready it goes on waiting.
    void repeat_sign_out(std::shared_ptr<const HttpRequest> up, std::shared_ptr<HttpConnection> conn,
                         const ExecContext& ctx, std::string request_id);
    void answer_problem(const std::shared_ptr<HttpConnection>& conn, const ExecContext& ctx,
                        int status, std::string_view slug, std::string_view title,
                        std::string_view detail, std::string_view path,
                        std::string_view request_id, bool retry_after = false) const;

    /// Verify the Bearer against the gateway audience. Returns "" when ok,
    /// otherwise a short reason: "no-credentials" (no Bearer at all),
    /// "unauthorized" (not a valid token of this audience — an expired token of
    /// another audience included), "expired" (this audience's, expired).
    std::string check_gateway_token(const HttpRequest& req) const;
    /// problem+json (RFC 9457) the gateway's way: type urn:apostol:gateway:<slug>,
    /// X-Request-Id — minted here unless @p request_id is given (the data plane
    /// has one already: the one the module saw). Every 401 also gets the
    /// challenge and a catalogue code (see the body); @p no_credentials marks a
    /// request that carried no Bearer at all.
    static void reply_problem(HttpResponse& resp, int status, std::string_view slug,
                       std::string_view title, std::string_view detail,
                       std::string_view instance_path, std::string_view request_id = {},
                       bool no_credentials = false);

    /// WWW-Authenticate for a 401 the gateway produces itself (RFC 6750 §3):
    /// a bare `Bearer` when the request carried no credentials (§3.1),
    /// otherwise Bearer error="invalid_token", with error_description only when
    /// @p detail is within the §3 alphabet — the go-platform host's rule.
    static void set_challenge(HttpResponse& resp, std::string_view detail, bool no_credentials);

    /// A path of v1_routes: the request runs as its API v1 twin, through the
    /// inherited AppServer::execute with the path's /api/v2 head replaced by
    /// /api/v1 — the same statement, the same session (README § API v1 routes).
    void execute_v1(const HttpRequest& req, std::shared_ptr<HttpConnection> conn,
                    const ExecContext& ctx, std::string_view method,
                    const std::string& payload, const ResultShaping& shaping);
    /// ExecContext::finish of a v1 route: X-Request-Id on every answer; a
    /// refusal (status >= 400) in application/json rewritten as problem+json,
    /// its ERR-… identifier kept (README § Errors). @p source is the text the
    /// answer was made from. Static: it runs after the module may be gone.
    static void v1_finish(HttpResponse& r, std::string_view source,
                          std::string_view instance_path, std::string_view request_id);
    /// The refusal of @p prefixes by v1_routes_ — the /register 409 text and
    /// the mirror's reason; empty — none overlaps.
    std::string v1_route_claim(const std::vector<std::string>& prefixes) const;

    // ── WebSocket ──────────────────────────────────────────────────────────

    std::shared_ptr<Node> add_node(WsConnection ws, std::string module,
                                   std::string instance, std::string peer_ip);
    void close_node(const std::shared_ptr<Node>& node, uint16_t code,
                    std::string_view reason);
    void drop_node(const std::shared_ptr<Node>& node);   // epoll detach + table update after a close/EOF

    void on_ws_message(const std::shared_ptr<Node>& node, uint8_t opcode,
                       const std::string& payload);
    void on_call(const std::shared_ptr<Node>& node, const std::string& u,
                 const std::string& action, const nlohmann::json& p);
    void on_reply(const std::shared_ptr<Node>& node, const nlohmann::json& msg);

    void handle_register  (const std::shared_ptr<Node>& node, const std::string& u, const nlohmann::json& p);
    void handle_heartbeat (const std::shared_ptr<Node>& node, const std::string& u, const nlohmann::json& p);
    void handle_status    (const std::shared_ptr<Node>& node, const std::string& u, const nlohmann::json& p);
    void handle_unregister(const std::shared_ptr<Node>& node, const std::string& u, const nlohmann::json& p);

    static void send_call_result(WsConnection& ws, std::string_view u, const nlohmann::json& p);
    static void send_call_error (WsConnection& ws, std::string_view u, int code, std::string_view message);
    void send_call(const std::shared_ptr<Node>& node, std::string_view action,
                   const nlohmann::json& p, AnswerFn answer = {});
    /// Hand a command's Answer to the HTTP connection waiting for it.
    void respond(const std::shared_ptr<void>& http_conn, const Answer& a) const;

    // ── Commands across workers (gateway_cmd) ──────────────────────────────

    /// The requesting side: a command for an instance another worker holds.
    struct Relay
    {
        std::shared_ptr<void> http_conn;
        std::string what;                     // "module/instance/command", for the log
        std::chrono::system_clock::time_point sent;
        bool notified{false};                 // pg_notify returned: the command is on the channel
    };
    void relay_command(const std::string& module, const std::string& instance, const std::string& command,
                       const nlohmann::json& p, std::shared_ptr<void> http_conn);
    /// The wire form of @p body on `gateway_cmd`: "<hmac hex>.<json>"; empty
    /// when there is no key.
    std::string cmd_sign(const nlohmann::json& body) const;
    /// NOTIFY `gateway_cmd` with @p payload (cmd_sign); @p on_sent — pg_notify
    /// returned, @p on_fail — the database answered with an error.
    void cmd_notify(std::string payload, std::function<void()> on_sent,
                    std::function<void(std::string_view)> on_fail);
    /// The holder's side: the module's answer to a relayed command, back to
    /// the worker that relayed it.
    void cmd_answer(const std::string& id, const std::string& to, const Answer& a);
    void on_cmd_notify(std::string_view payload);
    void on_cmd_notify_(std::string_view payload);
    /// The HMAC key of the channel, derived from the audience secret; empty —
    /// no secret, nothing is relayed or accepted.
    std::string cmd_key() const;
    /// A refused `gateway_cmd` message, throttled like mirror_refused().
    void cmd_refused(std::string_view reason);

    // ── Table ──────────────────────────────────────────────────────────────

    Instance* find_instance(const std::string& module, const std::string& instance);
    /// The registered, not-closing node behind (module, instance) on THIS
    /// worker, or nullptr.
    std::shared_ptr<Node> socket_of(const std::string& module, const std::string& instance) const;
    /// True when this worker writes the row: it holds the socket.
    bool owns(const Instance& inst) const
    { return inst.source == Source::socket && inst.owner_worker == pid_ && inst.owner_node == node_; }
    /// True when a row (a NOTIFY payload, a row read back) names THIS worker:
    /// its `node` equals node_ AND its `worker` equals pid_. A NULL or absent
    /// `node` — a row of a binary that does not write it — is never ours,
    /// whatever its pid (README § Identity).
    bool row_is_me(const nlohmann::json& row) const;
    /// "<node>:<pid>" of a row, for the log and the takeover; "(null):<pid>"
    /// for a row without `node`.
    static std::string row_identity(const nlohmann::json& row);

    /// Route resolution + instance choice (README § Routing table). Longest
    /// prefix among instances in `ready` that carry it; among those the least
    /// local in_flight, ties by round robin. `avoid_address` — the address a
    /// retry must not hit again (one retry, on ANOTHER instance); by
    /// address, not by row, because the failed row may be swept or replaced
    /// by the time the failure is reported. Empty — no exclusion. nullptr with
    /// `covered` false → 404 no-route (no prefix of any instance, in any state,
    /// covers the path), or 503 routes-loading before the first reload;
    /// nullptr with `covered` true → 503 no-instance.
    /// Only `ready` is in rotation: suspect, draining, overloaded, offline are
    /// out (README § Instance states).
    Instance* pick_instance(std::string_view path, std::string_view avoid_address, bool& covered);
    static bool prefix_covers(std::string_view prefix, std::string_view path);

    /// The headers on the copy that goes upstream (README § Headers): Cookie
    /// off, hop-by-hop off,
    /// Authorization = Bearer @p at (none added when @p at is empty — the
    /// client had nothing, Basic/Session/Secret pass as they are), one
    /// X-Forwarded-For (the incoming one from nginx, else the peer), X-Forwarded-
    /// Proto https, X-Gateway-Worker, a fresh X-Request-Id (the client's, if
    /// any, moves to X-Client-Request-Id). Returns the X-Request-Id it set.
    std::string shape_upstream(HttpRequest& up, std::string_view at, bool service_guest) const;
    static bool accept_guest_response(const HttpResponse& response, std::string_view token);
    /// The module's answer before it reaches the client: Set-Cookie of
    /// the module dropped (cookies are set by refresh only), X-Request-Id
    /// forced to ours.
    static void shape_downstream(HttpResponse& r, std::string_view request_id);
    /// The answer headers a script of an allowed @p origin may read (README
    /// § CORS); nothing for another origin, or when the module sets CORS itself.
    void expose_headers(HttpResponse& r, std::string_view origin) const;
    void set_state(Instance& inst, std::string_view to, std::string_view reason);
    nlohmann::json table_json() const;

    // ── Mirror in gateway.node (README § Mirror) ───────────────────────────
    //
    // Every write goes through one FIFO per worker (mirror_queue_): the pool
    // has several connections and dispatches to any idle one, so two writes
    // sent back to back may reach the database in either order — an `offline`
    // from a dropped socket overtaken by the `ready` of the reconnect would
    // leave the row offline until the next reload. One outstanding write at
    // a time keeps the order the worker saw.

    /// This worker's rows → offline, one statement, from on_stop(): the other
    /// workers hear of the stop at once instead of by the sweep. Best effort,
    /// within the shutdown drain. Not called when the master replaces the worker.
    void mirror_stop();

    /// Queue a mirror statement. @p on_result is called with the results of
    /// a successful run; a failure is logged (throttled) and dropped — the
    /// reload re-asserts what the database missed. @p kind non-empty
    /// marks a periodic write (seen, reload): a queued one of the same kind
    /// is replaced, not stacked — with the database away the queue would
    /// otherwise grow one per interval and replay the lot on reconnect.
    /// @p on_fail — the database answered with an error, or @p on_result threw.
    void mirror_exec(std::string sql, std::string what, PgQuery::ResultHandler on_result = {},
                     std::string kind = {}, std::function<void()> on_fail = {});
    void mirror_next();
    /// Upsert the row from @p inst. @p pre_reason non-empty — first mark the
    /// existing row offline with that reason (register: the previous socket,
    /// wherever it was, is over), then write @p inst.state with @p reason.
    /// @p reassert — the row is written only if it is still ours or offline
    /// (another worker may have registered the instance since our snapshot),
    /// and `registered` is kept: a re-assert is not a registration.
    void mirror_upsert(const Instance& inst, std::string_view pre_reason, std::string_view reason,
                       bool reassert = false);
    /// UPDATE state with @p reason in the gateway.reason GUC — of the row
    /// only while it still names this worker (node, pid).
    void mirror_state(const Instance& inst, std::string_view reason);
    /// `seen = now()` for the own instances that heartbeated within the last
    /// interval — one statement per worker per interval.
    void mirror_seen(std::chrono::system_clock::time_point now);
    /// Sweep (rows of OTHER workers with `seen` older than (offline_after + 1)
    /// intervals → offline) and re-read every non-offline row, in one
    /// transaction; then reconcile: own rows re-asserted, foreign rows
    /// mirrored, mirrored rows that are gone → offline.
    void mirror_reload();
    /// Mirror a row of another worker into the table; false — the row was
    /// refused (mirror_refusal) and nothing changed. A known instance leaving
    /// rotation (any state but ready) takes the state even from a refused row.
    bool mirror_apply(const nlohmann::json& row, std::string_view why);
    /// The /register checks on a row that did not come through /register —
    /// a NOTIFY (any role with CONNECT can issue one) or a row read back:
    /// names, `address` an IPv4 literal inside allowed_cidr, `prefixes` a
    /// non-empty array of valid prefixes overlapping neither each other nor a
    /// live instance of another module — in a reload, of the snapshot being
    /// applied (reload_claims_), not of the table it replaces. Empty —
    /// admissible; else the reason.
    std::string mirror_refusal(const nlohmann::json& row) const;
    /// mirror_refusal() that logs a refusal, throttled.
    bool mirror_admissible(const nlohmann::json& row, std::string_view why);
    void mirror_refused(const nlohmann::json& row, std::string_view why, std::string_view reason);
    /// NOTIFY `gateway` — the trigger's payload {op, module, instance, state,
    /// state_from, address, prefixes, worker, node, updated}. Own writes come
    /// back too. `updated` is now() of the writing transaction — not a version,
    /// never ordered by, never parsed.
    void on_gateway_notify(std::string_view payload);
    void on_gateway_notify_(std::string_view payload);
    /// A NOTIFY that would take over a live socket of this worker is a signal,
    /// not an order: the row is read back from gateway.node (writable by the
    /// gateway roles only, where pg_notify is open to any role with CONNECT)
    /// and the takeover acts on the row. Queued in the mirror FIFO behind this
    /// worker's own writes; one outstanding re-read per instance.
    void mirror_reread(const std::string& module, const std::string& instance);
    void take_over(const std::string& module, const std::string& instance, std::string_view by);
    static std::string sql_prefixes(const std::vector<std::string>& prefixes);
    static std::string sql_ident(std::string_view module, std::string_view instance);
    void mirror_warn(std::string_view what, std::string_view error);

    // ── Helpers ────────────────────────────────────────────────────────────

    static bool parse_control_path(std::string_view path, std::string_view control_path,
                                   std::string& module, std::string& instance,
                                   std::string& command);
    /// A module's answer that says its transaction did not start: nothing was
    /// executed and the request may be repeated.
    static bool not_started(const HttpResponse& response);
    static std::string_view miss_detail(bool covered);
    static std::string_view miss_slug(bool covered);
    static bool valid_name(std::string_view s);
    static bool valid_prefix(std::string_view s);
    static bool parse_address(std::string_view address, std::string& host, uint16_t& port);
    bool address_allowed(const std::string& host) const;
    static std::string new_uuid();

    // ── State ──────────────────────────────────────────────────────────────

    [[maybe_unused]] const Application& app_;   // terminating(), where libapostol has it
    EventLoop&            loop_;
    PgPool&               db_;            // worker pool (daemon) — the mirror lives in the project database
    bool                  enabled_{true};

    // module.GatewayAPI (README § Configuration)
    std::string control_path_{"/gateway"};
    bool is_guest_request(const HttpRequest& req) const;
    void refresh_guest_token();
    static void guest_unavailable(HttpResponse& resp, std::string_view path, std::string_view request_id);

    std::vector<std::string> guest_routes_;
    std::shared_ptr<ServiceToken> guest_token_ = std::make_shared<ServiceToken>();
    std::vector<std::string> v1_routes_;   // exact /api/v2/… paths served as API v1 (README § API v1 routes)
    int         heartbeat_interval_{5};
    int         suspect_after_{2};
    int         offline_after_{4};
    std::string audience_{"service"};
    int         connect_timeout_ms_{1000};
    int         response_timeout_ms_{30000};
    int         reload_interval_{60};
    struct Cidr { uint32_t net; uint32_t mask; };
    std::vector<Cidr> allowed_cidr_;

    static constexpr int         k_register_deadline_s = 5;
    static constexpr int         k_call_timeout_s      = 5;
    static constexpr std::size_t k_max_frame_bytes     = 64 * 1024;
    static constexpr int         k_close_grace_ms      = 1500;
    static constexpr int         k_passive_errors      = 5;      // connect failures → suspect
    // gateway_cmd: a command carries a deadline k_relay_send_s ahead; a holder
    // that gets it later drops it (with the database away a query waits in the
    // pool's queue with no error, and runs when it is back). The requester waits
    // k_relay_answer_s — past the deadline, the holder's own 5 s for the module
    // and its clock tick — so an answer from any holder that accepted the
    // command arrives before it gives up; only then does it answer 503 (pg_notify
    // never returned) or 504. Two cutoffs at one moment would let a holder run a
    // drain the caller was told did not go.
    static constexpr int         k_relay_send_s        = 2;
    static constexpr int         k_relay_answer_s      = k_relay_send_s + k_call_timeout_s + 2;
    static constexpr std::size_t k_notify_max_bytes    = 7900;   // NOTIFY payload limit is 8000

    std::unordered_map<int, std::shared_ptr<Node>> nodes_;          // by fd
    std::map<std::string, std::map<std::string, Instance>> table_;  // module → instance
    unsigned rr_{0};   // round-robin cursor for pick_instance ties
    std::map<std::string, Upstream> upstreams_;   // by "host:port"
    // Identity of this worker (README § Identity): node_ — Application::node_id()
    // ("node" of the configuration, else $NODE_NAME, else the host name), pid_
    // — its pid; self_ — "<node>:<pid>", Application::node_process_id(). A pid
    // alone repeats between pods and containers on one database.
    std::string node_;
    int         pid_{0};
    std::string self_;

    // mirror
    bool listen_armed_{false};
    std::chrono::system_clock::time_point next_seen_{};
    std::chrono::system_clock::time_point next_reload_{};
    std::chrono::system_clock::time_point mirror_warned_{};
    std::chrono::system_clock::time_point refused_warned_{};   // mirror_refused: once per reload_interval
    int                                   refused_quiet_{0};    // refusals not logged since
    // Set for the length of a reload's reconcile: module -> the prefixes its
    // live rows in the snapshot and this worker's own sockets hold, taken in
    // the order of `registered`. The cross-module check of
    // mirror_refusal runs against it instead of table_, which still holds
    // instances the same snapshot shows gone.
    const std::map<std::string, std::vector<std::string>>* reload_claims_{nullptr};
    struct MirrorWrite { std::string sql; std::string what; PgQuery::ResultHandler on_result; std::string kind;
                         std::function<void()> on_fail; };
    std::deque<MirrorWrite> mirror_queue_;
    bool mirror_busy_{false};
    bool          table_loaded_{false};   // a reload has succeeded (or k_reload_failures failed): a miss is a 404, not a 503
    // When this worker started: /register waits for the first reload (close
    // 1013) no longer than k_register_wait_s after it.
    std::chrono::system_clock::time_point born_{std::chrono::system_clock::now()};
    static constexpr int k_register_wait_s = 10;
    static constexpr int k_reload_failures = 3;
    int           reload_failures_{0};    // answered reloads that failed before the table ever loaded
    bool          stopping_{false};       // on_stop ran: nothing is written to the mirror any more
    std::uint64_t mirror_seq_{0};   // mirror_exec calls so far — orders a snapshot against own writes
    std::chrono::system_clock::time_point mirror_sent_{};   // when the outstanding write was sent

    // gateway_cmd
    bool cmd_listening_{false};                     // LISTEN gateway_cmd confirmed: an answer can reach us
    std::map<std::string, Relay> relays_;           // requesting side, by command id
    std::map<std::string, std::chrono::system_clock::time_point> cmd_seen_;   // holder side: accepted ids, until their deadline
    std::chrono::system_clock::time_point cmd_warned_{};
    int                                   cmd_quiet_{0};
};

} // namespace apostol
