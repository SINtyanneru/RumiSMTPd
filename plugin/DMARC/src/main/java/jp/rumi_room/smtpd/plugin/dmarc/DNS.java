package jp.rumi_room.smtpd.plugin.dmarc;

import java.util.*;
import javax.naming.*;
import javax.naming.directory.*;

public class DNS {
	/**
	 * SPFレコード取得の結果。recordがnullならレコードなし（none）。
	 * permerrorはv=spf1が2つ以上ある等の恒久エラー。
	 */
	public record SpfResult(String record, boolean permerror) {}

	public static SpfResult get_spf(String domain) {
		Optional<String[]> record_list = get_record(domain, "TXT");
		if (record_list.isEmpty()) return new SpfResult(null, false);

		String found = null;
		for (String record : record_list.get()) {
			//長いTXTは "\"前半\" \"後半\"" の形で来るので、引用符を外して繋ぐ
			record = record.replace("\" \"", "").replace("\"", "");
			if (record.toLowerCase().startsWith("v=spf1 ") || record.equalsIgnoreCase("v=spf1")) {
				if (found != null) return new SpfResult(null, true); //v=spf1が2つ以上はpermerror
				found = record;
			}
		}

		return new SpfResult(found, false);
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

	private static  Optional<String[]> get_record(String domain, String type) {
		Hashtable<String, String> env = new Hashtable<String, String>();
		env.put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory");

		//DNSが遅いときにSMTPセッションを長く止めないため
		env.put("com.sun.jndi.dns.timeout.initial", "5000");
		env.put("com.sun.jndi.dns.timeout.retries", "2");

		try {
			DirContext ctx = new InitialDirContext(env);
			try {
				Attributes attrs = ctx.getAttributes("dns:///" + domain, new String[] { type });
				Attribute txt = attrs.get(type);
				if (txt == null) return Optional.empty();

				String[] found = new String[txt.size()];
				for (int i = 0; i < txt.size(); i++) {
					String value = txt.get(i).toString();
					found[i] = value;
				}
				return Optional.of(found);
			} finally {
				ctx.close();
			}
		} catch (NameNotFoundException ex) {
			return Optional.empty(); //ドメイン自体が無い → none
		} catch (NamingException ex) {
			return Optional.empty(); //DNSエラー → temperror扱い（denyはしない）
		}
	}
}
