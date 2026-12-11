package jp.rumi_room.smtpd.plugin.dmarc;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * SPF評価（RFC 7208）。
 * DNS引き回数は合計10回まで、空振り（NXDOMAINや該当なし）は2回まで。
 */
public class Spf {
	public enum Result {
		PASS, FAIL, SOFTFAIL, NEUTRAL, NONE, TEMPERROR, PERMERROR
	}

	public record Outcome(Result result, String domain, String exp_text, String detail) {}

	private enum Match {
		MATCH, NO_MATCH, PERMERROR, TEMPERROR
	}

	private final String remote_ip_text;
	private final byte[] remote_ip;
	private final boolean remote_is_v4;
	private final String sender;
	private final String helo_domain;

	private int lookup_count;
	private String permerror_reason;
	private int void_count;
	private String exp_domain;

	public Spf(String remote_ip, String sender, String helo_domain) {
		this.remote_ip_text = remote_ip;
		this.sender = sender;
		this.helo_domain = helo_domain;

		byte[] parsed = parse_v4(remote_ip);
		if (parsed == null) parsed = normalize_v4_mapped(parse_v6(remote_ip));
		this.remote_ip = parsed;
		this.remote_is_v4 = parsed != null && parsed.length == 4;
	}

	public Outcome evaluate(String domain) {
		if (remote_ip == null) return new Outcome(Result.PERMERROR, domain, null, "remote_ip is null");
		Result result = evaluate_inner(domain, true);
		String exp_text = null;
		if (result == Result.FAIL && exp_domain != null) {
			exp_text = fetch_exp_text(domain);
		}
		return new Outcome(result, domain, exp_text, permerror_reason);
	}

	private Result permerror(String reason) {
		if (permerror_reason == null) permerror_reason = reason;
		return Result.PERMERROR;
	}

	private String fetch_exp_text(String domain) {
		String target = expand_macro(exp_domain, domain);
		if (target == null) return null;
		for (String txt : DNS.get_txt_joined(target)) {
			String expanded = expand_macro(txt, domain);
			if (expanded != null) return expanded;
		}
		return null;
	}

	private Result evaluate_inner(String domain, boolean top) {
		DNS.SpfResult fetched = DNS.get_spf(domain);
		if (fetched.temperror()) return Result.TEMPERROR;
		if (fetched.permerror()) return permerror("multiple v=spf1 records: " + domain);
		if (fetched.record() == null) {
			//include/redirect先にSPFが無いのはpermerror
			return top ? Result.NONE : permerror("no spf record at include target: " + domain);
		}

		String redirect = null;
		List<String> mechanism_list = new ArrayList<String>();
		String[] term_list = fetched.record().trim().split("\\s+");
		for (String term : term_list) {
			if (term.equalsIgnoreCase("v=spf1")) continue;
			if (is_modifier(term)) {
				int eq = term.indexOf('=');
				String name = term.substring(0, eq).toLowerCase();
				if (name.equals("redirect")) {
					if (redirect != null) return permerror("multiple redirect: " + domain); //redirectが2つはpermerror
					redirect = term.substring(eq + 1);
				} else if (name.equals("exp") && top) {
					exp_domain = term.substring(eq + 1);
				}
				//未知の修飾子は無視する（仕様どおり）
				continue;
			}
			mechanism_list.add(term);
		}

		for (String term : mechanism_list) {
			char qualifier = '+';
			String body = term;
			if (body.length() > 0 && "+-~?".indexOf(body.charAt(0)) >= 0) {
				qualifier = body.charAt(0);
				body = body.substring(1);
			}

			Match match = evaluate_mechanism(body, domain);
			if (match == Match.PERMERROR) return permerror("mechanism permerror: " + body + " (" + domain + ")");
			if (match == Match.TEMPERROR) return Result.TEMPERROR;
			if (match == Match.MATCH) return qualifier_result(qualifier);
		}

		if (redirect != null) {
			if (count_lookup() == false) return permerror("lookup limit at redirect: " + domain);
			String target = expand_macro(redirect, domain);
			if (target == null) return permerror("bad redirect macro: " + redirect);
			return evaluate_inner(target, false);
		}

		return Result.NEUTRAL;
	}

	private Result qualifier_result(char qualifier) {
		switch (qualifier) {
			case '+': return Result.PASS;
			case '-': return Result.FAIL;
			case '~': return Result.SOFTFAIL;
			default: return Result.NEUTRAL;
		}
	}

	private boolean is_modifier(String term) {
		int eq = term.indexOf('=');
		if (eq <= 0) return false;
		for (int i = 0; i < eq; i++) {
			char c = term.charAt(i);
			boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
			if (ok == false) return false;
		}
		return true;
	}

	private boolean count_lookup() {
		lookup_count++;
		return lookup_count <= 10;
	}

	private boolean count_void() {
		void_count++;
		return void_count <= 2;
	}

	/**
	 * 仕組み1個の評価。bodyは修飾子を剥がした残り。
	 */
	private Match evaluate_mechanism(String body, String domain) {
		int colon = body.indexOf(':');
		int slash = body.indexOf('/');
		String name;
		String rest;
		if (colon >= 0 && (slash < 0 || colon < slash)) {
			name = body.substring(0, colon).toLowerCase();
			rest = body.substring(colon + 1);
		} else if (slash >= 0) {
			name = body.substring(0, slash).toLowerCase();
			rest = body.substring(slash);
		} else {
			name = body.toLowerCase();
			rest = "";
		}

		switch (name) {
			case "all": {
				if (rest.isEmpty() == false) return Match.PERMERROR;
				return Match.MATCH;
			}
			case "ip4": {
				return evaluate_ip(rest, true);
			}
			case "ip6": {
				return evaluate_ip(rest, false);
			}
			case "a": {
				return evaluate_a(rest, domain);
			}
			case "mx": {
				return evaluate_mx(rest, domain);
			}
			case "include": {
				return evaluate_include(rest, domain);
			}
			case "exists": {
				return evaluate_exists(rest, domain);
			}
			case "ptr": {
				return evaluate_ptr(rest, domain);
			}
			default: {
				return Match.PERMERROR; //未知の仕組みはpermerror
			}
		}
	}

	private Match evaluate_ip(String rest, boolean v4) {
		String addr_text = rest;
		int len = v4 ? 32 : 128;
		int slash = rest.lastIndexOf('/');
		if (slash >= 0) {
			String len_text = rest.substring(slash + 1);
			String addr_part = rest.substring(0, slash);
			try {
				len = Integer.parseInt(len_text);
			} catch (NumberFormatException ex) {
				return Match.PERMERROR;
			}
			if (len < 0 || len > (v4 ? 32 : 128)) return Match.PERMERROR;
			addr_text = addr_part;
		}

		byte[] network = v4 ? parse_v4(addr_text) : parse_v6(addr_text);
		if (network == null) return Match.PERMERROR;
		if (remote_is_v4 != v4) return Match.NO_MATCH; //アドレス族が違うのは不一致
		return ip_match(network, len, remote_ip) ? Match.MATCH : Match.NO_MATCH;
	}

	/**
	 * a/mx/ptrの引数（[:ドメイン][/v4長][//v6長]）を分解する。
	 * 戻り値は {ドメイン（null可）, v4長, v6長}、不正ならnull。
	 */
	private String[] parse_domain_cidr(String rest) {
		String domain = null;
		int v4_len = 32;
		int v6_len = 128;

		String s = rest;
		int double_slash = s.indexOf("//");
		if (double_slash >= 0) {
			try {
				v6_len = Integer.parseInt(s.substring(double_slash + 2));
			} catch (NumberFormatException ex) {
				return null;
			}
			s = s.substring(0, double_slash);
		}
		int slash = s.indexOf('/');
		if (slash >= 0) {
			try {
				v4_len = Integer.parseInt(s.substring(slash + 1));
			} catch (NumberFormatException ex) {
				return null;
			}
			s = s.substring(0, slash);
		}
		if (s.isEmpty() == false) domain = s;
		if (v4_len < 0 || v4_len > 32 || v6_len < 0 || v6_len > 128) return null;
		return new String[] { domain, String.valueOf(v4_len), String.valueOf(v6_len) };
	}

	private Match evaluate_a(String rest, String domain) {
		String[] parsed = parse_domain_cidr(rest);
		if (parsed == null) return Match.PERMERROR;
		String target = parsed[0] == null ? domain : expand_macro(parsed[0], domain);
		if (target == null) return Match.PERMERROR;
		if (count_lookup() == false) return Match.PERMERROR;

		Optional<String[]> addr_list = remote_is_v4 ? DNS.get_a(target) : DNS.get_aaaa(target);
		if (addr_list.isEmpty() || addr_list.get().length == 0) {
			if (DNS.last_lookup_error()) return Match.TEMPERROR;
			return count_void() ? Match.NO_MATCH : Match.PERMERROR;
		}
		if (addr_list.get().length > 10) return Match.PERMERROR;

		int len = remote_is_v4 ? Integer.parseInt(parsed[1]) : Integer.parseInt(parsed[2]);
		for (String addr_text : addr_list.get()) {
			byte[] addr = remote_is_v4 ? parse_v4(addr_text) : normalize_v4_mapped(parse_v6(addr_text));
			if (addr == null || addr.length != remote_ip.length) continue;
			if (ip_match(addr, len, remote_ip)) return Match.MATCH;
		}
		return Match.NO_MATCH;
	}

	private Match evaluate_mx(String rest, String domain) {
		String[] parsed = parse_domain_cidr(rest);
		if (parsed == null) return Match.PERMERROR;
		String target = parsed[0] == null ? domain : expand_macro(parsed[0], domain);
		if (target == null) return Match.PERMERROR;
		if (count_lookup() == false) return Match.PERMERROR;

		Optional<String[]> mx_list = DNS.get_mx(target);
		if (mx_list.isEmpty() || mx_list.get().length == 0) {
			if (DNS.last_lookup_error()) return Match.TEMPERROR;
			return count_void() ? Match.NO_MATCH : Match.PERMERROR;
		}
		if (mx_list.get().length > 10) return Match.PERMERROR;

		int len = remote_is_v4 ? Integer.parseInt(parsed[1]) : Integer.parseInt(parsed[2]);
		for (String mx : mx_list.get()) {
			//MXの値は "10 mail.example.jp." の形
			String host = mx.trim();
			int space = host.indexOf(' ');
			if (space >= 0) host = host.substring(space + 1).trim();
			if (host.endsWith(".")) host = host.substring(0, host.length() - 1);

			Optional<String[]> addr_list = remote_is_v4 ? DNS.get_a(host) : DNS.get_aaaa(host);
			if (addr_list.isEmpty() || addr_list.get().length == 0) {
				if (DNS.last_lookup_error()) return Match.TEMPERROR;
				if (count_void() == false) return Match.PERMERROR;
				continue;
			}
			if (addr_list.get().length > 10) return Match.PERMERROR;
			for (String addr_text : addr_list.get()) {
				byte[] addr = remote_is_v4 ? parse_v4(addr_text) : normalize_v4_mapped(parse_v6(addr_text));
				if (addr == null || addr.length != remote_ip.length) continue;
				if (ip_match(addr, len, remote_ip)) return Match.MATCH;
			}
		}
		return Match.NO_MATCH;
	}

	private Match evaluate_include(String rest, String domain) {
		if (rest.isEmpty()) return Match.PERMERROR;
		String target = expand_macro(rest, domain);
		if (target == null) return Match.PERMERROR;
		if (count_lookup() == false) return Match.PERMERROR;

		Result inner = evaluate_inner(target, false);
		switch (inner) {
			case PASS: return Match.MATCH;
			case FAIL: return Match.NO_MATCH;
			case SOFTFAIL: return Match.NO_MATCH;
			case NEUTRAL: return Match.NO_MATCH;
			case TEMPERROR: return Match.TEMPERROR;
			default: return Match.PERMERROR; //NONEとPERMERROR
		}
	}

	private Match evaluate_exists(String rest, String domain) {
		if (rest.isEmpty()) return Match.PERMERROR;
		String target = expand_macro(rest, domain);
		if (target == null) return Match.PERMERROR;
		if (count_lookup() == false) return Match.PERMERROR;

		Optional<String[]> addr_list = DNS.get_a(target);
		if (addr_list.isPresent() && addr_list.get().length > 0) return Match.MATCH;
		if (DNS.last_lookup_error()) return Match.TEMPERROR;
		return count_void() ? Match.NO_MATCH : Match.PERMERROR;
	}

	private Match evaluate_ptr(String rest, String domain) {
		String[] parsed = parse_domain_cidr(rest);
		if (parsed == null) return Match.PERMERROR;
		String target = parsed[0] == null ? domain : expand_macro(parsed[0], domain);
		if (target == null) return Match.PERMERROR;
		if (count_lookup() == false) return Match.PERMERROR;

		Optional<String[]> ptr_list = DNS.get_ptr(reverse_name());
		if (ptr_list.isEmpty() || ptr_list.get().length == 0) {
			if (DNS.last_lookup_error()) return Match.TEMPERROR;
			return count_void() ? Match.NO_MATCH : Match.PERMERROR;
		}

		int checked = 0;
		for (String ptr : ptr_list.get()) {
			if (checked >= 10) break;
			checked++;
			String host = ptr.trim();
			if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
			String lower = host.toLowerCase();
			String target_lower = target.toLowerCase();
			if (lower.equals(target_lower) == false && lower.endsWith("." + target_lower) == false) continue;

			//前方確認: ホストのA/AAAAに接続元IPが含まれること
			Optional<String[]> addr_list = remote_is_v4 ? DNS.get_a(host) : DNS.get_aaaa(host);
			if (addr_list.isEmpty()) continue;
			for (String addr_text : addr_list.get()) {
				byte[] addr = remote_is_v4 ? parse_v4(addr_text) : normalize_v4_mapped(parse_v6(addr_text));
				if (addr != null && addr.length == remote_ip.length && ip_match(addr, remote_ip.length * 8, remote_ip)) return Match.MATCH;
			}
		}
		return Match.NO_MATCH;
	}

	private String reverse_name() {
		if (remote_is_v4) {
			return (remote_ip[3] & 0xFF) + "." + (remote_ip[2] & 0xFF) + "." + (remote_ip[1] & 0xFF) + "." + (remote_ip[0] & 0xFF) + ".in-addr.arpa";
		}
		StringBuilder sb = new StringBuilder();
		for (int i = 15; i >= 0; i--) {
			sb.append(Integer.toHexString(remote_ip[i] & 0xF)).append('.');
			sb.append(Integer.toHexString((remote_ip[i] >> 4) & 0xF)).append('.');
		}
		sb.append("ip6.arpa");
		return sb.toString();
	}

	/**
	 * マクロ展開（%{...}）。不正なマクロはnullを返す（permerror）。
	 */
	private String expand_macro(String text, String domain) {
		StringBuilder out = new StringBuilder();
		int i = 0;
		while (i < text.length()) {
			char c = text.charAt(i);
			if (c != '%') {
				out.append(c);
				i++;
				continue;
			}
			if (i + 1 >= text.length()) return null;
			char next = text.charAt(i + 1);
			if (next == '%') {
				out.append('%');
				i += 2;
				continue;
			}
			if (next == '_') {
				out.append(' ');
				i += 2;
				continue;
			}
			if (next == '-') {
				out.append("%20");
				i += 2;
				continue;
			}
			if (next != '{') return null;

			int close = text.indexOf('}', i + 2);
			if (close < 0 || close == i + 2) return null;
			String inside = text.substring(i + 2, close);
			String expanded = expand_macro_body(inside, domain);
			if (expanded == null) return null;
			out.append(expanded);
			i = close + 1;
		}
		return out.toString();
	}

	private String expand_macro_body(String inside, String domain) {
		char letter = inside.charAt(0);
		boolean url_encode = letter >= 'A' && letter <= 'Z';
		char lower = Character.toLowerCase(letter);

		String value;
		switch (lower) {
			case 's': value = sender_text(); break;
			case 'l': {
				String s = sender_text();
				int at = s.lastIndexOf('@');
				value = at >= 0 ? s.substring(0, at) : s;
				break;
			}
			case 'o': {
				String s = sender_text();
				int at = s.lastIndexOf('@');
				value = at >= 0 ? s.substring(at + 1) : s;
				break;
			}
			case 'd': value = domain; break;
			case 'i': value = macro_ip(); break;
			case 'p': value = "unknown"; break; //検証済みドメイン名は省略
			case 'v': value = remote_is_v4 ? "in-addr" : "ip6"; break;
			case 'h': value = helo_domain; break;
			default: return null;
		}

		//変換子: [数字][r][区切り文字...]
		int pos = 1;
		int take = -1;
		StringBuilder digits = new StringBuilder();
		while (pos < inside.length() && inside.charAt(pos) >= '0' && inside.charAt(pos) <= '9') {
			digits.append(inside.charAt(pos));
			pos++;
		}
		if (digits.length() > 0) {
			//桁数が大きすぎる変換子はpermerror（NumberFormatExceptionで落とさない）
			if (digits.length() > 3) return null;
			take = Integer.parseInt(digits.toString());
		}
		boolean reverse = false;
		if (pos < inside.length() && inside.charAt(pos) == 'r') {
			reverse = true;
			pos++;
		}
		String delimiters = inside.substring(pos);
		if (delimiters.isEmpty()) delimiters = ".";

		List<String> part_list = new ArrayList<String>();
		StringBuilder current = new StringBuilder();
		for (int j = 0; j < value.length(); j++) {
			char c = value.charAt(j);
			if (delimiters.indexOf(c) >= 0) {
				part_list.add(current.toString());
				current.setLength(0);
			} else {
				current.append(c);
			}
		}
		part_list.add(current.toString());

		if (take >= 0 && take < part_list.size()) {
			part_list = new ArrayList<String>(part_list.subList(part_list.size() - take, part_list.size()));
		}
		if (reverse) {
			List<String> reversed = new ArrayList<String>();
			for (int j = part_list.size() - 1; j >= 0; j--) reversed.add(part_list.get(j));
			part_list = reversed;
		}

		String joined = String.join(".", part_list);
		if (url_encode) joined = url_encode(joined);
		return joined;
	}

	private String sender_text() {
		if (sender == null || sender.isEmpty()) return "postmaster@" + helo_domain;
		return sender;
	}

	private String macro_ip() {
		if (remote_is_v4) return remote_ip_text;
		//IPv6はニブルをドット区切りにした形
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < 16; i++) {
			if (i > 0) sb.append('.');
			sb.append(Integer.toHexString((remote_ip[i] >> 4) & 0xF)).append('.').append(Integer.toHexString(remote_ip[i] & 0xF));
		}
		return sb.toString();
	}

	private String url_encode(String text) {
		StringBuilder out = new StringBuilder();
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			boolean safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
			if (safe) {
				out.append(c);
			} else {
				out.append('%').append(String.format("%02X", (int) c));
			}
		}
		return out.toString();
	}

	private boolean ip_match(byte[] network, int len, byte[] ip) {
		int full_bytes = len / 8;
		int rest_bits = len % 8;
		for (int i = 0; i < full_bytes; i++) {
			if (network[i] != ip[i]) return false;
		}
		if (rest_bits == 0) return true;
		int mask = 0xFF << (8 - rest_bits);
		return (network[full_bytes] & mask) == (ip[full_bytes] & mask);
	}

	private static byte[] parse_v4(String text) {
		if (text == null) return null;
		String[] part_list = text.split("\\.", -1);
		if (part_list.length != 4) return null;
		byte[] out = new byte[4];
		for (int i = 0; i < 4; i++) {
			String part = part_list[i];
			if (part.isEmpty() || part.length() > 3) return null;
			int value = 0;
			for (int j = 0; j < part.length(); j++) {
				char c = part.charAt(j);
				if (c < '0' || c > '9') return null;
				value = value * 10 + (c - '0');
			}
			if (value > 255) return null;
			out[i] = (byte) value;
		}
		return out;
	}

	private static byte[] parse_v6(String text) {
		if (text == null || text.contains(":") == false) return null;
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' || c == '.';
			if (ok == false) return null;
		}
		try {
			byte[] addr = InetAddress.getByName(text).getAddress();
			return addr.length == 16 ? addr : null;
		} catch (Exception ex) {
			return null;
		}
	}

	private static byte[] normalize_v4_mapped(byte[] addr) {
		if (addr == null || addr.length != 16) return addr;
		for (int i = 0; i < 10; i++) {
			if (addr[i] != 0) return addr;
		}
		if (addr[10] != (byte) 0xFF || addr[11] != (byte) 0xFF) return addr;
		return new byte[] { addr[12], addr[13], addr[14], addr[15] };
	}
}
