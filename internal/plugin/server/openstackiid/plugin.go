package openstackiid

import (
	"context"
	"crypto/tls"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/spiffe/spire-plugin-sdk/pluginsdk"
	agentstorev1 "github.com/spiffe/spire-plugin-sdk/proto/spire/hostservice/server/agentstore/v1"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dihedron/openstack-spiffe/internal/issuer/aggregator"
	"github.com/dihedron/openstack-spiffe/internal/issuer/keystore"
	"github.com/dihedron/openstack-spiffe/internal/plugin/config"
	"github.com/dihedron/openstack-spiffe/internal/plugin/logging"
	"github.com/dihedron/openstack-spiffe/pkg/iid"
	"github.com/dihedron/openstack-spiffe/pkg/syslog"
)

// maxPayloadBytes caps the attestation payload: a token of at most
// iid.MaxTokenBytes in a small JSON envelope.
const maxPayloadBytes = iid.MaxTokenBytes + 1024

// trustDomainPattern matches the characters a SPIFFE trust domain name may
// hold.
var trustDomainPattern = regexp.MustCompile(`^[a-z0-9._-]+$`)

var (
	_ pluginsdk.NeedsLogger       = (*Plugin)(nil)
	_ pluginsdk.NeedsHostServices = (*Plugin)(nil)
)

// Config is the plugin_data block of the server configuration.
type Config struct {
	JWKSURL                string   `hcl:"jwks_url"`
	JWKSCACertPath         string   `hcl:"jwks_ca_cert_path"`
	TLSMinVersion          string   `hcl:"tls_min_version"`
	JWKSRefreshInterval    string   `hcl:"jwks_refresh_interval"`
	JWKSFetchTimeout       string   `hcl:"jwks_fetch_timeout"`
	JWKSMinRefetchInterval string   `hcl:"jwks_min_refetch_interval"`
	JWKSStaleKeyRetention  string   `hcl:"jwks_stale_key_retention"`
	AllowedProjectIDs      []string `hcl:"allowed_project_ids"`
	ClockSkewTolerance     string   `hcl:"clock_skew_tolerance"`
	// AllowedTagKeys lists the tag keys that become selectors; unset, every
	// tag does (T-3).
	AllowedTagKeys []string `hcl:"allowed_tag_keys"`
	// Reattest is CanReattest (default true; S-4, E-4).
	Reattest *bool `hcl:"reattest"`
	// ReattestAlertWindow is how soon a second attestation of an instance
	// raises an alert (default 5m, 0 disables, at most 1h; S-4, E-1).
	ReattestAlertWindow string `hcl:"reattest_alert_window"`
	// AuditSyslog sends the audit records to syslog too (R-2).
	AuditSyslog *AuditSyslogConfig `hcl:"audit_syslog"`
}

// AuditSyslogConfig is the audit_syslog block.
type AuditSyslogConfig struct {
	Enabled  bool   `hcl:"enabled"`
	Socket   string `hcl:"socket"`
	Facility string `hcl:"facility"`
	AppName  string `hcl:"app_name"`
}

var configKeys = []string{
	"jwks_url", "jwks_ca_cert_path", "tls_min_version",
	"jwks_refresh_interval", "jwks_fetch_timeout", "jwks_min_refetch_interval", "jwks_stale_key_retention",
	"allowed_project_ids", "clock_skew_tolerance",
	"allowed_tag_keys", "reattest", "reattest_alert_window",
	"audit_syslog.enabled", "audit_syslog.socket", "audit_syslog.facility", "audit_syslog.app_name",
}

// ConfigKeys returns the keys plugin_data accepts, a block's keys as
// "block.key" (the documentation's completeness test reads them).
func ConfigKeys() []string { return slices.Clone(configKeys) }

// auditSettings is the validated audit_syslog block; comparable, so that a
// new Configure replaces the sink only when it changed.
type auditSettings struct {
	enabled         bool
	socket, appName string
	facility        syslog.Facility
}

// settings is the validated configuration, with the key source it drives.
type settings struct {
	trustDomain string
	skew        time.Duration
	// allowedProjects is nil when every project is allowed.
	allowedProjects map[string]bool
	// allowedTags is nil when every tag becomes a selector.
	allowedTags map[string]bool
	reattest    bool
	// alertWindow is 0 when re-attestation alerts are disabled.
	alertWindow time.Duration
	audit       auditSettings
	// warnings are logged once the configuration is in place.
	warnings []string
	keys     *keySource
}

// Plugin is the server-side openstack_iid node attestor.
type Plugin struct {
	nodeattestorv1.UnimplementedNodeAttestorServer
	configv1.UnimplementedConfigServer

	now func() time.Time
	// replay and reattests belong to the process, not to the
	// configuration: a new Configure call keeps them, with the startup
	// watermark.
	replay    *replayCache
	reattests *reattestTracker
	// reservations hold the agent IDs attested with reattest = false until
	// the end of their token's acceptance window, so that SPIRE Server has
	// recorded the agent before another attestation of it gets past TOFU
	reservations *expiringSet

	mu       sync.RWMutex
	settings *settings
	// store is SPIRE Server's AgentStore host service, which trust on first
	// use needs (reattest = false); hasStore is false when SPIRE Server did
	// not provide it
	store    agentstorev1.AgentStoreServiceClient
	hasStore bool

	// logMu guards the logging setup: the handler records go to (SPIRE's
	// log, through hclog) and the syslog audit sink, if any.
	logMu   sync.Mutex
	logBase slog.Handler
	sink    *auditSink
}

// auditSink sends the audit records to syslog.
type auditSink struct {
	settings auditSettings
	handler  *syslog.AuditHandler
}

// auditDrainTimeout bounds how long a replaced sink's queued records are
// sent for.
const auditDrainTimeout = 5 * time.Second

// shutdownDrainTimeout bounds the drain in Close: SPIRE stops a plugin
// through go-plugin, which kills the process 2s after asking it to exit.
const shutdownDrainTimeout = 1500 * time.Millisecond

// New returns an unconfigured Plugin.
func New() *Plugin {
	return &Plugin{
		now:          time.Now,
		replay:       newReplayCache(maxReplayEntries, processStart),
		reattests:    newReattestTracker(maxTrackedInstances),
		reservations: newExpiringSet(maxReplayEntries),
	}
}

// BrokerHostServices takes SPIRE Server's AgentStore host service, which
// reattest = false needs: SPIRE leaves trust on first use to the node
// attestor (S-4, E-4).
func (p *Plugin) BrokerHostServices(broker pluginsdk.ServiceBroker) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hasStore = broker.BrokerClient(&p.store)
	return nil
}

// SetLogger routes the plugin's logs, and those of log/slog, to SPIRE.
func (p *Plugin) SetLogger(logger hclog.Logger) {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	p.logBase = logging.NewHandler(logger)
	p.installLogging()
}

// installLogging makes the default logger write to the base handler and,
// if a sink is set, its audit records to syslog too; callers hold logMu.
func (p *Plugin) installLogging() {
	handler := p.logBase
	if p.sink != nil {
		handler = slog.NewMultiHandler(p.logBase, p.sink.handler)
	}
	slog.SetDefault(slog.New(handler))
}

// applyAudit sets up the syslog audit sink for the configured settings,
// unless they did not change, draining the previous sink if any. It fails,
// keeping the previous setup, if the socket cannot be opened.
func (p *Plugin) applyAudit(a auditSettings) error {
	p.logMu.Lock()
	defer p.logMu.Unlock()
	if (p.sink == nil && !a.enabled) || (p.sink != nil && p.sink.settings == a) {
		return nil
	}
	var next *auditSink
	if a.enabled {
		client, err := syslog.New(syslog.WithSocket(a.socket), syslog.WithApplication(a.appName))
		if err != nil {
			return fmt.Errorf("%w: audit_syslog: %w", config.ErrInvalid, err)
		}
		handler, err := syslog.NewAuditHandler(client, a.facility,
			syslog.WithFailureFunc(func(err error) {
				slog.Warn("syslog audit records dropped, they remain in SPIRE Server's log", "socket", a.socket, "error", err)
			}),
			syslog.WithRecoveryFunc(func(dropped uint64) {
				slog.Warn("syslog audit records delivered again", "socket", a.socket, "dropped", dropped)
			}))
		if err != nil {
			_ = client.Close()
			return fmt.Errorf("%w: audit_syslog: %w", config.ErrInvalid, err)
		}
		next = &auditSink{settings: a, handler: handler}
	}
	if p.sink == nil {
		// combine with whatever handler is in place: normally SPIRE's
		p.logBase = slog.Default().Handler()
	}
	previous := p.sink
	p.sink = next
	p.installLogging()
	if previous != nil {
		ctx, cancel := context.WithTimeout(context.Background(), auditDrainTimeout)
		defer cancel()
		if err := previous.handler.Close(ctx); err != nil {
			slog.Warn("audit records of the replaced syslog sink may be lost", "error", err)
		}
	}
	return nil
}

// Configure validates the plugin_data block and the trust domain, then
// replaces the configuration and the key source atomically.
func (p *Plugin) Configure(ctx context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	s, err := p.parseConfig(req)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	p.mu.RLock()
	hasStore := p.hasStore
	p.mu.RUnlock()
	if !s.reattest && !hasStore {
		s.keys.close()
		// a TOFU mode the plugin could not enforce would be worse than none
		return nil, status.Errorf(codes.InvalidArgument, "%v: reattest = false needs SPIRE Server's AgentStore host service, which it did not provide", config.ErrInvalid)
	}
	if err := p.applyAudit(s.audit); err != nil {
		s.keys.close()
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	p.mu.Lock()
	previous := p.settings
	p.settings = s
	p.mu.Unlock()
	if previous != nil {
		previous.keys.close()
	}
	for _, warning := range s.warnings {
		slog.WarnContext(ctx, "configuration warning", "message", warning)
	}
	return &configv1.ConfigureResponse{}, nil
}

func (p *Plugin) parseConfig(req *configv1.ConfigureRequest) (*settings, error) {
	trustDomain := req.GetCoreConfiguration().GetTrustDomain()
	if !trustDomainPattern.MatchString(trustDomain) {
		return nil, fmt.Errorf("%w: trust domain %q from the core configuration is not a valid SPIFFE trust domain name", config.ErrInvalid, trustDomain)
	}
	var c Config
	if err := config.Decode(req.GetHclConfiguration(), &c, configKeys); err != nil {
		return nil, err
	}
	s := &settings{trustDomain: trustDomain}

	u, err := url.Parse(c.JWKSURL)
	switch {
	case c.JWKSURL == "":
		return nil, fmt.Errorf("%w: jwks_url is required", config.ErrInvalid)
	case err != nil || u.Scheme != "https" || u.Host == "":
		return nil, fmt.Errorf("%w: jwks_url: %q is not an https URL", config.ErrInvalid, c.JWKSURL)
	case strings.HasSuffix(u.Path, "/jwks/local.json"):
		return nil, fmt.Errorf("%w: jwks_url: %q serves a single replica's keys; use the peered replicas' or the aggregator's /.well-known/jwks.json", config.ErrInvalid, c.JWKSURL)
	}

	var minTLS uint16
	switch c.TLSMinVersion {
	case "", "1.3":
		minTLS = tls.VersionTLS13
	case "1.2":
		minTLS = tls.VersionTLS12
	default:
		return nil, fmt.Errorf("%w: tls_min_version: %q, want \"1.2\" or \"1.3\"", config.ErrInvalid, c.TLSMinVersion)
	}
	client, err := aggregator.NewHTTPClient(c.JWKSCACertPath, minTLS)
	if err != nil {
		return nil, fmt.Errorf("%w: jwks_ca_cert_path: %w", config.ErrInvalid, err)
	}

	refresh, err := config.Duration("jwks_refresh_interval", c.JWKSRefreshInterval, 30*time.Second, time.Second, 0)
	if err != nil {
		return nil, err
	}
	fetchTimeout, err := config.Duration("jwks_fetch_timeout", c.JWKSFetchTimeout, 5*time.Second, time.Millisecond, 0)
	if err != nil {
		return nil, err
	}
	if fetchTimeout >= refresh {
		return nil, fmt.Errorf("%w: jwks_fetch_timeout: %v must be less than jwks_refresh_interval (%v)", config.ErrInvalid, fetchTimeout, refresh)
	}
	minRefetch, err := config.Duration("jwks_min_refetch_interval", c.JWKSMinRefetchInterval, 5*time.Second, time.Millisecond, 0)
	if err != nil {
		return nil, err
	}
	retention, err := config.Duration("jwks_stale_key_retention", c.JWKSStaleKeyRetention, iid.TTL, iid.TTL, 0)
	if err != nil {
		return nil, err
	}
	if s.skew, err = config.Duration("clock_skew_tolerance", c.ClockSkewTolerance, 30*time.Second, 0, time.Minute); err != nil {
		return nil, err
	}
	if len(c.AllowedProjectIDs) > 0 {
		s.allowedProjects = map[string]bool{}
		for i, id := range c.AllowedProjectIDs {
			if err := iid.ValidateProjectID(id); err != nil {
				return nil, fmt.Errorf("%w: allowed_project_ids[%d]: %w", config.ErrInvalid, i, err)
			}
			s.allowedProjects[id] = true
		}
	}

	if len(c.AllowedTagKeys) > 0 {
		s.allowedTags = map[string]bool{}
		for i, key := range c.AllowedTagKeys {
			if err := iid.ValidateTagKey(key); err != nil {
				return nil, fmt.Errorf("%w: allowed_tag_keys[%d]: %w", config.ErrInvalid, i, err)
			}
			s.allowedTags[key] = true
		}
	}
	s.reattest = c.Reattest == nil || *c.Reattest
	if s.alertWindow, err = config.Duration("reattest_alert_window", c.ReattestAlertWindow, 5*time.Minute, 0, time.Hour); err != nil {
		return nil, err
	}
	if s.audit, err = parseAuditSyslog(c.AuditSyslog); err != nil {
		return nil, err
	}

	if c.JWKSCACertPath == "" {
		s.warnings = append(s.warnings, "jwks_ca_cert_path is not set: every public CA is trusted for the JWK Set (S-5)")
	}
	if s.allowedProjects == nil {
		s.warnings = append(s.warnings, "allowed_project_ids is not set: any project's instances attest, including those meant for another SPIRE deployment trusting the same issuer (S-8)")
	}
	if s.allowedTags == nil {
		s.warnings = append(s.warnings, "allowed_tag_keys is not set: every tag of a token becomes a selector, and tags are set by the instance's owner (T-3)")
	}
	if !s.audit.enabled {
		s.warnings = append(s.warnings, "audit_syslog is disabled: audit records reach only SPIRE Server's log (R-2)")
	}

	if s.keys, err = newKeySource(keySourceConfig{
		url: c.JWKSURL, client: client,
		refresh: refresh, fetchTimeout: fetchTimeout, retention: retention, minRefetch: minRefetch,
		now: p.now,
	}); err != nil {
		return nil, fmt.Errorf("%w: jwks_url: %w", config.ErrInvalid, err)
	}
	return s, nil
}

// parseAuditSyslog validates the audit_syslog block, with its defaults.
func parseAuditSyslog(c *AuditSyslogConfig) (auditSettings, error) {
	a := auditSettings{socket: syslog.DefaultSocket, appName: "openstack-server-plugin", facility: syslog.FacilityAuthpriv}
	if c == nil {
		return a, nil
	}
	a.enabled = c.Enabled
	if c.Socket != "" {
		a.socket = c.Socket
	}
	if c.AppName != "" {
		a.appName = c.AppName
	}
	if err := syslog.ValidateAppName(a.appName); err != nil {
		return a, fmt.Errorf("%w: audit_syslog.app_name: %w", config.ErrInvalid, err)
	}
	if c.Facility != "" {
		facility, err := syslog.ParseFacility(c.Facility)
		if err != nil {
			return a, fmt.Errorf("%w: audit_syslog.facility: %w", config.ErrInvalid, err)
		}
		a.facility = facility
	}
	return a, nil
}

func (p *Plugin) getSettings() (*settings, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.settings == nil {
		return nil, status.Error(codes.FailedPrecondition, "not configured")
	}
	return p.settings, nil
}

// Close stops the key source's background polling, and drains and closes
// the syslog audit sink (R-2). It is safe to call on an unconfigured plugin
// and idempotent.
func (p *Plugin) Close() {
	p.mu.Lock()
	if p.settings != nil {
		p.settings.keys.close()
	}
	p.mu.Unlock()
	p.logMu.Lock()
	defer p.logMu.Unlock()
	if p.sink != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownDrainTimeout)
		defer cancel()
		err := p.sink.handler.Close(ctx)
		p.sink = nil
		p.installLogging()
		if err != nil {
			slog.Warn("audit records still queued for syslog may be lost", "error", err)
		}
	}
}

// Attest verifies the agent's token and, if it passes every check, returns
// the agent's SPIFFE ID and selectors, built from the verified claims only.
func (p *Plugin) Attest(stream nodeattestorv1.NodeAttestor_AttestServer) error {
	s, err := p.getSettings()
	if err != nil {
		return err
	}
	ctx := stream.Context()
	req, err := stream.Recv()
	if err != nil {
		return err
	}
	payload := req.GetPayload()
	if len(payload) > maxPayloadBytes {
		return status.Errorf(codes.InvalidArgument, "attestation payload of %d bytes, at most %d allowed", len(payload), maxPayloadBytes)
	}
	var body struct {
		JWT string `json:"jwt"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return status.Errorf(codes.InvalidArgument, "decoding attestation payload: %v", err)
	}
	if body.JWT == "" {
		return status.Error(codes.InvalidArgument, "attestation payload carries no jwt")
	}

	header, claims, err := p.verify(ctx, s, body.JWT)
	if err != nil {
		return err
	}
	for key := range claims.Tags {
		if s.allowedTags != nil && !s.allowedTags[key] {
			// tenants set tags: only the operator's keys become selectors
			slog.DebugContext(ctx, "tag ignored: not in allowed_tag_keys", "instance_id", claims.InstanceID, "key", key)
		}
	}
	attributes := &nodeattestorv1.AgentAttributes{
		SpiffeId:       SPIFFEID(s.trustDomain, claims),
		SelectorValues: Selectors(claims, s.allowedTags),
		CanReattest:    s.reattest,
	}
	// R-2: the jti ties this agent identity to the issuer's token_issued
	// record, and so to the Nova call and the key behind its token
	slog.InfoContext(ctx, "agent attested", syslog.AuditKey, "agent_attested",
		"project_id", claims.ProjectID, "instance_id", claims.InstanceID, "spiffe_id", attributes.SpiffeId,
		"jti", claims.ID, "kid", header.KeyID, "iat", claims.IssuedAt, "exp", claims.Expiry,
		"selectors", len(attributes.SelectorValues))
	now := p.now()
	if previous, interval, seen := p.reattests.record(claims.InstanceID, claims.ID, now); seen && s.alertWindow > 0 && interval < s.alertWindow {
		// never a rejection: a thief attesting first would lock the
		// legitimate agent out
		slog.WarnContext(ctx, "possible token theft: instance re-attested", syslog.AuditKey, "reattest_alert",
			"project_id", claims.ProjectID, "instance_id", claims.InstanceID,
			"jti", claims.ID, "previous_jti", previous, "interval", interval.Round(time.Second).String())
	}
	if err := stream.Send(&nodeattestorv1.AttestResponse{
		Response: &nodeattestorv1.AttestResponse_AgentAttributes{AgentAttributes: attributes},
	}); err != nil {
		if !s.reattest {
			// SPIRE Server never got the answer, so it records no agent
			p.reservations.remove(attributes.SpiffeId)
		}
		return err
	}
	return nil
}

// verify runs every check on the token, the replay checks last so that
// only tokens passing every other check reach the replay cache, and maps
// failures to gRPC statuses. The token itself is never logged.
func (p *Plugin) verify(ctx context.Context, s *settings, token string) (iid.Header, iid.Claims, error) {
	keys, err := s.keys.keys(ctx)
	if err != nil {
		return iid.Header{}, iid.Claims{}, status.Errorf(codes.Unavailable, "reading verification keys: %v", err)
	}
	now := p.now()
	header, claims, err := Verify(token, lookupIn(keys), now, s.skew)
	if errors.Is(err, ErrUnknownKID) {
		// a key published since the last poll, or a peer that was briefly
		// unreachable: re-fetch (rate-limited) and try once more
		s.keys.refetch(ctx)
		if keys, err = s.keys.keys(ctx); err != nil {
			return iid.Header{}, iid.Claims{}, status.Errorf(codes.Unavailable, "reading verification keys: %v", err)
		}
		header, claims, err = Verify(token, lookupIn(keys), now, s.skew)
	}
	log := slog.With(append(kidAttributes(header.KeyID), "project_id", claims.ProjectID, "instance_id", claims.InstanceID)...)
	switch {
	case errors.Is(err, ErrUnknownKID) && len(keys) == 0:
		log.ErrorContext(ctx, "attestation rejected: no verification keys", "error", err)
		return iid.Header{}, iid.Claims{}, status.Error(codes.Unavailable, "no verification keys: the JWK Set has not been fetched successfully within jwks_stale_key_retention")
	case err != nil:
		log.WarnContext(ctx, "attestation rejected", "error", err)
		return iid.Header{}, iid.Claims{}, status.Errorf(codes.PermissionDenied, "attestation rejected: %v", err)
	}

	if s.allowedProjects != nil && !s.allowedProjects[claims.ProjectID] {
		log.WarnContext(ctx, "attestation rejected: project not allowed")
		return iid.Header{}, iid.Claims{}, status.Errorf(codes.PermissionDenied, "attestation rejected: project %s is not in allowed_project_ids", claims.ProjectID)
	}

	// TOFU last but the replay cache: only verified tokens reach the host
	// service, and a refused attempt does not burn its jti
	agentID := SPIFFEID(s.trustDomain, claims)
	if !s.reattest {
		if err := p.firstAttestation(ctx, log, agentID, claims, now, s.skew); err != nil {
			return iid.Header{}, iid.Claims{}, err
		}
	}

	if err := p.replay.record(claims, now, s.skew); err != nil {
		if !s.reattest {
			p.reservations.remove(agentID)
		}
		switch {
		case errors.Is(err, ErrReplayCacheFull):
			log.ErrorContext(ctx, "attestation rejected: replay cache full", "error", err)
			return iid.Header{}, iid.Claims{}, status.Errorf(codes.Unavailable, "attestation rejected: %v", err)
		default:
			// transient for a legitimate agent: its next attempt carries a
			// fresh token
			log.WarnContext(ctx, "attestation rejected", "error", err)
			return iid.Header{}, iid.Claims{}, status.Errorf(codes.PermissionDenied, "attestation rejected: %v; a fresh token is needed", err)
		}
	}
	return header, claims, nil
}

// firstAttestation enforces trust on first use (reattest = false, S-4,
// E-4): it refuses an agent ID SPIRE Server already holds, until an
// operator evicts it. SPIRE Server does not refuse it on CanReattest =
// false, which only makes it renew the agent's SVID without attesting
// again. SPIRE Server records the agent only once the plugin has answered,
// so the agent ID is reserved first, until the end of the token's
// acceptance window: a concurrent attestation of it is refused here, and
// a refused one releases the reservation.
func (p *Plugin) firstAttestation(ctx context.Context, log *slog.Logger, agentID string, claims iid.Claims, now time.Time, skew time.Duration) error {
	added, err := p.reservations.add(agentID, time.Unix(claims.Expiry, 0).Add(skew), now)
	switch {
	case err != nil:
		log.ErrorContext(ctx, "attestation rejected: TOFU reservations full", "spiffe_id", agentID)
		return status.Errorf(codes.Unavailable, "attestation rejected: TOFU reservations full (%d entries)", p.reservations.max)
	case !added:
		return refuseAttested(ctx, log, agentID, claims)
	}
	p.mu.RLock()
	store := p.store
	p.mu.RUnlock()
	_, err = store.GetAgentInfo(ctx, &agentstorev1.GetAgentInfoRequest{AgentId: agentID})
	switch status.Code(err) {
	case codes.NotFound:
		return nil
	case codes.OK:
		p.reservations.remove(agentID)
		return refuseAttested(ctx, log, agentID, claims)
	default:
		p.reservations.remove(agentID)
		log.ErrorContext(ctx, "attestation rejected: checking whether the agent is attested", "spiffe_id", agentID, "error", err)
		return status.Errorf(codes.Unavailable, "attestation rejected: checking whether the agent is attested: %v", err)
	}
}

// refuseAttested logs the reattest_refused audit record and returns the
// "already attested" error. The token's jti ties the refusal to the Nova
// call that produced it: a refused second presenter is a likely token theft.
func refuseAttested(ctx context.Context, log *slog.Logger, agentID string, claims iid.Claims) error {
	log.WarnContext(ctx, "attestation refused: agent already attested and reattest is false", syslog.AuditKey, "reattest_refused",
		"spiffe_id", agentID, "jti", claims.ID)
	return status.Errorf(codes.PermissionDenied, "attestation rejected: agent %s is already attested and reattest is false: evict it to attest again", agentID)
}

// kidAttributes returns the log attributes describing a token's kid: the kid
// itself if it is well-formed, otherwise only its length, since a malformed
// kid is attacker-controlled content.
func kidAttributes(kid string) []any {
	if iid.ValidateKeyID(kid) != nil {
		return []any{"kid", "invalid", "kid_length", len(kid)}
	}
	return []any{"kid", kid}
}

func lookupIn(keys map[string]keystore.PublicKey) KeyLookup {
	return func(kid string) (keystore.PublicKey, bool) {
		k, ok := keys[kid]
		return k, ok
	}
}
