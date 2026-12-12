# A relying party for the OpenID Foundation's conformance suite: logs in through each test module
# and writes what the library did to `conformance/logs/<module>.log`. See `conformance/README.md`.
#
# ```sh
# OIDC_ISSUER=https://www.certification.openid.net/test/a/radbas-oidc/ \
#   OIDC_CLIENT_ID=client OIDC_CLIENT_SECRET=secret crystal run conformance/rp.cr
# ```
require "http/server"
require "../src/radbas-oidc"

module Conformance
  ISSUER        = ENV["OIDC_ISSUER"]? || abort("OIDC_ISSUER is required, e.g. https://www.certification.openid.net/test/a/<alias>/")
  CLIENT_ID     = ENV["OIDC_CLIENT_ID"]? || abort("OIDC_CLIENT_ID is required")
  CLIENT_SECRET = ENV["OIDC_CLIENT_SECRET"]?.presence
  PORT          = (ENV["PORT"]? || "8080").to_i
  REDIRECT_URI  = ENV["OIDC_REDIRECT_URI"]? || "http://localhost:#{PORT}/callback"
  LOG_DIR       = "#{__DIR__}/logs"

  # A login in progress: the test module it belongs to and what the authorization request sent.
  record Pending, test : String, request : Radbas::OIDC::AuthorizationRequest

  # One provider per test module, so caches (discovery, keys) behave as in an application within
  # a module, e.g. on key rotation, but don't leak from one module into the next.
  @@providers = {} of String => Radbas::OIDC::Provider
  @@pending = {} of String => Pending
  @@mutex = Mutex.new

  def self.handle(context : HTTP::Server::Context) : Nil
    case context.request.path
    when "/"         then index(context)
    when "/start"    then start(context)
    when "/callback" then callback(context)
    else                  context.response.respond_with_status(:not_found)
    end
  end

  # A form to start a login for a test module.
  private def self.index(context : HTTP::Server::Context) : Nil
    context.response.content_type = "text/html"
    context.response.print <<-HTML
      <!doctype html><title>radbas-oidc conformance RP</title>
      <p>Issuer: #{HTML.escape(ISSUER)}</p>
      <form action="/start"><input name="module" size="60" placeholder="oidcc-client-test" autofocus>
      <button>Log in</button></form>
      HTML
  end

  private def self.start(context : HTTP::Server::Context) : Nil
    test = context.request.query_params["module"]?.to_s.strip
    unless test.matches?(/\A[a-z0-9-]+\z/)
      context.response.respond_with_status(:bad_request, "module must be a test module name")
      return
    end
    provider = @@mutex.synchronize do
      @@providers[test] ||= Radbas::OIDC::Provider.new(ISSUER, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI)
    end
    request = Radbas::OIDC::AuthorizationRequest.new
    uri = provider.authorize_uri(request)
    @@mutex.synchronize { @@pending[request.state] = Pending.new(test, request) }
    log(test, "authorization request: #{uri}")
    # a String would be escaped again
    context.response.redirect(URI.parse(uri))
  rescue ex : Radbas::OIDC::Error
    log(test || "unknown", "start failed: #{describe(ex)}")
    respond(context, :bad_gateway, "start failed: #{describe(ex)}")
  end

  private def self.callback(context : HTTP::Server::Context) : Nil
    params = context.request.query_params
    pending = @@mutex.synchronize { @@pending.delete(params["state"]? || "") }
    unless pending
      log("unknown", "callback without a known state: #{params}")
      respond(context, :bad_request, "callback without a known state")
      return
    end
    test = pending.test
    provider = @@mutex.synchronize { @@providers[test] }
    log(test, "callback: #{params}")
    login = begin
      provider.callback(params, pending.request)
    rescue ex : Radbas::OIDC::Error
      log(test, "login refused: #{describe(ex)}")
      respond(context, :ok, "#{test}: login refused: #{describe(ex)}")
      return
    end
    log(test, "login accepted, ID token claims: #{login.claims.raw.to_json}")
    begin
      info = provider.userinfo(login)
      log(test, "UserInfo accepted: #{info.raw.to_json}")
      respond(context, :ok, "#{test}: login accepted for #{login.claims.subject}, UserInfo accepted")
    rescue ex : Radbas::OIDC::Error
      log(test, "UserInfo refused: #{describe(ex)}")
      respond(context, :ok, "#{test}: login accepted for #{login.claims.subject}, UserInfo refused: #{describe(ex)}")
    end
  end

  private def self.describe(ex : Exception) : String
    "#{ex.class.name.split("::").last}: #{ex.message}"
  end

  private def self.respond(context : HTTP::Server::Context, status : HTTP::Status, message : String) : Nil
    context.response.status = status
    context.response.content_type = "text/html"
    context.response.print %(<!doctype html><p>#{HTML.escape(message)}</p><p><a href="/">Next module</a></p>)
  end

  private def self.log(test : String, message : String) : Nil
    line = "#{Time.utc.to_rfc3339(fraction_digits: 3)} #{message}"
    puts "[#{test}] #{line}"
    Dir.mkdir_p(LOG_DIR)
    File.write("#{LOG_DIR}/#{test}.log", "#{line}\n", mode: "a")
  end
end

server = HTTP::Server.new { |context| Conformance.handle(context) }
address = server.bind_tcp("127.0.0.1", Conformance::PORT)
puts "Conformance RP on http://#{address}, redirect URI #{Conformance::REDIRECT_URI}"
server.listen
