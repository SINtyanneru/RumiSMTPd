package jp.rumi_room.smtpd.plugin.dmarc;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import javax.naming.*;
import javax.naming.directory.*;

public class DNS {
	/**
	 * SPFレコード取得の結果。recordがnullならレコードなし（none）。
	 * permerrorはv=spf1が2つ以上ある等の恒久エラー。
	 * temperrorはDNSエラーで取得できなかった場合。
	 */
	public record SpfResult(String record, boolean permerror, boolean temperror) {}

	//直前のget_recordがDNSエラー（レコード無しではない）で終わったか
	private static final ThreadLocal<Boolean> last_error = ThreadLocal.withInitial(() -> false);

	public static boolean last_lookup_error() {
		return last_error.get();
	}

	public static SpfResult get_spf(String domain) {
		Optional<String[]> record_list = get_record(domain, "TXT");
		if (record_list.isEmpty()) return new SpfResult(null, false, last_error.get());

		String found = null;
		for (String record : record_list.get()) {
			//長いTXTは "\"前半\" \"後半\"" の形で来るので、引用符を外して繋ぐ
			record = record.replace("\" \"", "").replace("\"", "");
			if (record.toLowerCase().startsWith("v=spf1 ") || record.equalsIgnoreCase("v=spf1")) {
				if (found != null) return new SpfResult(null, true, false); //v=spf1が2つ以上はpermerror
				found = record;
			}
		}

		return new SpfResult(found, false, false);
	}

	public static Optional<String[]> get_a(String domain) {
		Optional<String[]> record_list = get_record(domain, "A");

		return record_list;
	}


	public static Optional<String[]> get_aaaa(String domain) {
		Optional<String[]> record_list = get_record(domain, "AAAA");

		return record_list;
	}

	public static Optional<String[]> get_mx(String domain) {
		Optional<String[]> record_list = get_record(domain, "MX");

		return record_list;
	}

	/**
	 * TXTレコードを引用符外し・結合済みの文字列リストで返す（DKIM鍵など用）
	 */
	public static List<String> get_txt_joined(String domain) {
		Optional<String[]> record_list = get_record(domain, "TXT");
		if (record_list.isEmpty()) return List.of();

		List<String> out = new ArrayList<String>();
		for (String record : record_list.get()) {
			out.add(record.replace("\" \"", "").replace("\"", ""));
		}
		return out;
	}

	public static Optional<String[]> get_ptr(String reversed_name) {
		Optional<String[]> record_list = get_record(reversed_name, "PTR");

		return record_list;
	}

	//テスト用ゾーン（-Drumismtpd.dns.zonefile=パス で有効化。1行1レコード: 名前 種別 値）
	private static Map<String, Map<String, List<String>>> zone_cache;

	private static Optional<String[]> zone_lookup(String domain, String type) {
		if (zone_cache == null) {
			zone_cache = new HashMap<String, Map<String, List<String>>>();
			try {
				for (String line : Files.readAllLines(Path.of(System.getProperty("rumismtpd.dns.zonefile")))) {
					String trimmed = line.trim();
					if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
					String[] part_list = trimmed.split("\\s+", 3);
					if (part_list.length < 3) continue;
					zone_cache
						.computeIfAbsent(part_list[0].toLowerCase(), k -> new HashMap<String, List<String>>())
						.computeIfAbsent(part_list[1].toUpperCase(), k -> new ArrayList<String>())
						.add(part_list[2]);
				}
			} catch (IOException ex) {
				ex.printStackTrace();
			}
		}

		Map<String, List<String>> by_type = zone_cache.get(domain.toLowerCase());
		if (by_type == null) return Optional.empty();
		List<String> value_list = by_type.get(type.toUpperCase());
		if (value_list == null) return Optional.empty();
		return Optional.of(value_list.toArray(new String[0]));
	}

	private static String strip_trailing_dot(String name) {
		String trimmed = name.trim();
		if (trimmed.endsWith(".")) trimmed = trimmed.substring(0, trimmed.length() - 1);
		return trimmed;
	}

	//1種別だけを引く（種別を混ぜて引くとJNDIがエラーになることがあるため分ける）
	private static Optional<String[]> query_once(DirContext ctx, String domain, String type) throws NamingException {
		Attributes attrs = ctx.getAttributes("dns:///" + domain, new String[] { type });
		Attribute attr = attrs.get(type);
		if (attr == null || attr.size() == 0) return Optional.empty();
		String[] found = new String[attr.size()];
		for (int i = 0; i < attr.size(); i++) {
			found[i] = attr.get(i).toString();
		}
		return Optional.of(found);
	}

	private static Optional<String[]> get_record(String domain, String type) {
		last_error.set(false);
		if (System.getProperty("rumismtpd.dns.zonefile") != null) {
			//SESのEasy DKIM等、CNAME委譲先に実レコードがある場合があるためCNAMEを追う
			String current = domain;
			for (int hop = 0; hop < 5; hop++) {
				Optional<String[]> found = zone_lookup(current, type);
				if (found.isPresent()) return found;
				if (type.equalsIgnoreCase("CNAME")) return Optional.empty();
				Optional<String[]> cname = zone_lookup(current, "CNAME");
				if (cname.isEmpty()) return Optional.empty();
				current = strip_trailing_dot(cname.get()[0]);
			}
			return Optional.empty();
		}

		Hashtable<String, String> env = new Hashtable<String, String>();
		env.put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory");

		//テスト用: -Drumismtpd.dns.server=127.0.0.1:5353 で参照先DNSを差し替える
		String dns_server = System.getProperty("rumismtpd.dns.server");
		if (dns_server != null) env.put("java.naming.provider.url", "dns://" + dns_server);

		//DNSが遅いときにSMTPセッションを長く止めないため
		env.put("com.sun.jndi.dns.timeout.initial", "5000");
		env.put("com.sun.jndi.dns.timeout.retries", "2");

		//大きなTXT応答などで一時的に失敗することがあるため、DNSエラー時は1回だけ再試行する
		for (int attempt = 0; attempt < 2; attempt++) {
			try {
				DirContext ctx = new InitialDirContext(env);
				try {
					//SESのEasy DKIM等、CNAME委譲先に実レコードがある場合があるためCNAMEを追う
					String current = domain;
					for (int hop = 0; hop < 5; hop++) {
						Optional<String[]> found = query_once(ctx, current, type);
						if (found.isPresent()) return found;
						if (type.equalsIgnoreCase("CNAME")) return Optional.empty();
						Optional<String[]> cname = query_once(ctx, current, "CNAME");
						if (cname.isEmpty()) return Optional.empty();
						current = strip_trailing_dot(cname.get()[0]);
					}
					return Optional.empty();
				} finally {
					ctx.close();
				}
			} catch (NameNotFoundException ex) {
				return Optional.empty(); //ドメイン自体が無い → none
			} catch (NamingException ex) {
				last_error.set(true); //DNSエラー → temperror（レコード無しと区別する）
			}
		}
		return Optional.empty();
	}
}
