# :nodoc:
# The HTTP side of talking to a provider: clients with timeouts, JSON responses, and which URLs
# are safe to use. Failures raise `ProviderError`.
module Radbas::OIDC::Transport
  extend self

  CONNECT_TIMEOUT = 5.seconds
  READ_TIMEOUT    = 10.seconds

  # Hosts that may be reached over plain http, for development.
  private LOOPBACK = {"localhost", "127.0.0.1", "::1"}

  # Whether *url* uses https, or http on a loopback host.
  def secure?(url : String) : Bool
    uri = URI.parse(url)
    return false unless uri.host.presence
    uri.scheme == "https" || (uri.scheme == "http" && LOOPBACK.includes?(uri.hostname))
  rescue URI::Error
    false
  end

  # The JSON document at *url*, as a *type*.
  def get_json(url : String, type : T.class) : T forall T
    response = with_client(url) do |client, uri|
      client.get(uri.request_target, headers: HTTP::Headers{"Accept" => "application/json"})
    end
    raise ProviderError.new("#{url} answered #{response.status_code}") unless response.success?
    parse(url) { T.from_json(response.body) }
  end

  # Yields a client for *url*, with timeouts, and the parsed *url*, and closes the client.
  def with_client(url : String, &)
    uri = URI.parse(url)
    client = HTTP::Client.new(uri)
    client.connect_timeout = CONNECT_TIMEOUT
    client.read_timeout = READ_TIMEOUT
    begin
      yield client, uri
    ensure
      client.close
    end
  rescue ex : IO::Error | OpenSSL::Error | URI::Error | ArgumentError
    raise ProviderError.new("#{url} can't be reached: #{ex.message}", cause: ex)
  end

  # Yields, and raises `ProviderError` if the block fails to parse *what*.
  def parse(what : String, &)
    yield
  rescue ex : JSON::ParseException
    raise ProviderError.new("#{what} is malformed: #{ex.message}", cause: ex)
  end
end
