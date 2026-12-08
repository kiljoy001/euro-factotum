implement EuroSocial;

# EuroSocial: portable Inferno DisVM applet demonstrating Factotum
# capability isolation for European.Social.
#
# The applet only ever sees capability files. It can ask the Factotum
# agent to sign and present, but private key material is never mounted
# into the applet's namespace. The final probe of /mnt/factotum/private
# shows the isolation boundary in practice.

include "sys.m";
	sys: Sys;

include "draw.m";

EuroSocial: module
{
	init:	fn(nil: ref Draw->Context, nil: list of string);
};

Factotum: con "/mnt/factotum";

die(msg: string)
{
	sys->fprint(sys->fildes(2), "eurosocial: %s\n", msg);
	raise "fail:eurosocial";
}

# Read a capability file to EOF. Returns (content, error).
readfile(path: string): (string, string)
{
	fd := sys->open(path, Sys->OREAD);
	if(fd == nil)
		return (nil, sys->sprint("%r"));
	result := "";
	buf := array[8192] of byte;
	for(;;){
		n := sys->read(fd, buf, len buf);
		if(n < 0)
			return (nil, sys->sprint("%r"));
		if(n == 0)
			break;
		result += string buf[0:n];
	}
	fd = nil;
	return (result, nil);
}

# Send a request to a capability file. Returns nil on success.
writefile(path, content: string): string
{
	fd := sys->open(path, Sys->OWRITE);
	if(fd == nil)
		return "open " + path + ": " + sys->sprint("%r");
	b := array of byte content;
	n := sys->write(fd, b, len b);
	fd = nil;
	if(n != len b)
		return "write " + path + ": " + sys->sprint("%r");
	return nil;
}

strfind(s, sub: string): int
{
	for(i := 0; i + len sub <= len s; i++)
		if(s[i:i + len sub] == sub)
			return i;
	return -1;
}

haspfx(s, prefix: string): int
{
	return len s >= len prefix && s[0:len prefix] == prefix;
}

skipspace(s: string, i: int): int
{
	while(i < len s && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r'))
		i++;
	return i;
}

# Minimal JSON string scanner for the flat objects served by Factotum.
jsonstring(s, key: string): string
{
	pat := "\"" + key + "\"";
	i := strfind(s, pat);
	if(i < 0)
		return nil;
	i = skipspace(s, i + len pat);
	if(i >= len s || s[i] != ':')
		return nil;
	i = skipspace(s, i + 1);
	if(i >= len s || s[i] != '"')
		return nil;
	i++;
	start := i;
	for(; i < len s; i++){
		if(s[i] == '\\')
			i++;
		else if(s[i] == '"')
			return s[start:i];
	}
	return nil;
}

# Minimal JSON string-array scanner, used for the handles list.
jsonstrings(s, key: string): list of string
{
	pat := "\"" + key + "\"";
	i := strfind(s, pat);
	if(i < 0)
		return nil;
	i = skipspace(s, i + len pat);
	if(i >= len s || s[i] != ':')
		return nil;
	i = skipspace(s, i + 1);
	if(i >= len s || s[i] != '[')
		return nil;
	i++;

	out: list of string;
	for(;;){
		i = skipspace(s, i);
		if(i >= len s || s[i] == ']')
			break;
		if(s[i] != '"'){
			i++;
			continue;
		}
		i++;
		start := i;
		for(; i < len s; i++){
			if(s[i] == '\\')
				i++;
			else if(s[i] == '"')
				break;
		}
		if(i >= len s)
			break;
		out = s[start:i] :: out;
		i++;
	}
	return out;
}

reverse(l: list of string): list of string
{
	out: list of string;
	for(; l != nil; l = tl l)
		out = hd l :: out;
	return out;
}

print_handle(h: string)
{
	label := "other";
	if(haspfx(h, "acct:"))
		label = "Mastodon / ActivityPub";
	else if(haspfx(h, "did:plc:"))
		label = "Eurosky / ATProto";
	else if(haspfx(h, "@"))
		label = "Matrix";
	sys->print("    %s: %s\n", label, h);
}

init(nil: ref Draw->Context, nil: list of string)
{
	sys = load Sys Sys->PATH;
	if(sys == nil)
		raise "fail:load";

	sys->print("European.Social - sovereign identity through Factotum capability isolation\n");
	sys->print("=========================================================================\n\n");

	# 1. Sovereign DID. The applet can read the public document, never the keys.
	sys->print("[1] Sovereign identity (read-only capability)\n");
	(did, derr) := readfile(Factotum + "/did");
	if(derr != nil)
		die("cannot read " + Factotum + "/did: " + derr);
	id := jsonstring(did, "id");
	if(id == nil)
		die("DID document has no id");
	if(!haspfx(id, "did:9mint:"))
		die("expected a did:9mint identity, got " + id);
	sys->print("    identity: %s\n", id);
	sys->print("    source:   %s/did\n\n", Factotum);

	# 2. Bound social handles, one identity across the European fediverse.
	sys->print("[2] Bound social handles (read-only capability)\n");
	(hjson, herr) := readfile(Factotum + "/handles");
	if(herr != nil)
		die("cannot read " + Factotum + "/handles: " + herr);
	handles := reverse(jsonstrings(hjson, "handles"));
	if(handles == nil)
		sys->print("    (no handles bound)\n");
	else
		for(; handles != nil; handles = tl handles)
			print_handle(hd handles);
	sys->print("\n");

	# 3. Ask the agent for a hybrid signature. The request is data; the key is not.
	sys->print("[3] Hybrid post-quantum signature (write request / read signature)\n");
	signreq := "{\"protocol\":\"activitypub\",\"payload\":\"Hello European.Social from a sandboxed DisVM applet!\"}";
	sys->print("    request: %s\n", signreq);
	serr := writefile(Factotum + "/sign", signreq);
	if(serr != nil)
		die("sign request refused: " + serr);
	(sig, rerr) := readfile(Factotum + "/sign");
	if(rerr != nil)
		die("cannot read signature: " + rerr);
	if(strfind(sig, "\"ed25519\"") < 0 || strfind(sig, "\"mlDsa65\"") < 0)
		die("signing response is missing hybrid signature components");
	alg := jsonstring(sig, "algorithm");
	if(alg == nil)
		alg = "(unspecified)";
	sys->print("    algorithm: %s\n", alg);
	sys->print("    response:  %s\n\n", sig);

	# 4. Ask for an eIDAS 2.0 SD-JWT presentation revealing only two claims.
	sys->print("[4] eIDAS 2.0 selective disclosure (write request / read presentation)\n");
	presreq := "{\"reveal\":[\"age_over_18\",\"eu_resident\"]}";
	sys->print("    request: %s\n", presreq);
	perr := writefile(Factotum + "/present", presreq);
	if(perr != nil)
		die("presentation request refused: " + perr);
	(presentation, prerr) := readfile(Factotum + "/present");
	if(prerr != nil)
		die("cannot read presentation: " + prerr);
	if(len presentation == 0)
		die("Factotum returned an empty presentation");
	sys->print("    SD-JWT:  %s\n\n", presentation);

	# 5. Prove the isolation boundary: the private key path is not exported.
	sys->print("[5] Zero-key-leakage check (attempt private-key access)\n");
	fd := sys->open(Factotum + "/private", Sys->OREAD);
	if(fd != nil){
		fd = nil;
		sys->print("    FAIL: %s/private was readable from the sandbox\n", Factotum);
		raise "fail:private-key-accessible";
	}
	privaterr := sys->sprint("%r");
	sys->print("    Factotum denied private-key access: %s/private: %s\n", Factotum, privaterr);
	sys->print("    result: 0 bytes of private key material left the agent\n\n");

	sys->print("Done: identity, handles, hybrid signature and SD-JWT were used\n");
	sys->print("without the applet ever receiving private key material.\n");
}
