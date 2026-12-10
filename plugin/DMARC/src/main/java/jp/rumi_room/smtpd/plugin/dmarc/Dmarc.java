package jp.rumi_room.smtpd.plugin.dmarc;

import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/**
 * DMARC評価（RFC 7489）。
 */
public class Dmarc {
	public enum Action {
		DELIVER, QUARANTINE, REJECT, TEMPFAIL
	}

	public record Record(String p, String sp, int pct, boolean aspf_strict, boolean adkim_strict, String rua) {}

	public record Fetched(Record record, String policy_domain, boolean subdomain, boolean dns_error) {}

	public record Outcome(boolean record_found, boolean pass, Action action, String from_domain, String policy_domain, String detail) {}

	/**
	 * From:ヘッダー値からドメインを抜く。不正（無し・複数）ならnull。
	 */
	public static String extract_from_domain(String from_header) {
		if (from_header == null) return null;
		String value = strip_comments(from_header).trim();
		if (value.isEmpty()) return null;

		String address;
		int lt = value.indexOf('<');
		int gt = value.indexOf('>');
		if (lt >= 0 && gt > lt) {
			address = value.substring(lt + 1, gt).trim();
			//<...>の外に別のアドレスがある（複数宛先）は不正
			String rest = (value.substring(0, lt) + value.substring(gt + 1)).trim();
			if (rest.contains("@")) return null;
		} else {
			//引用符の中のカンマは数えない
			if (count_unquoted(value, ',') > 0) return null;
			address = value;
			//表示名が付いた裸アドレス（Alice alice@example.jp）は最後のトークンを取る
			int space = address.lastIndexOf(' ');
			if (space >= 0) address = address.substring(space + 1);
			address = address.replace("\"", "").trim();
		}

		int at = address.lastIndexOf('@');
		if (at < 0 || at == address.length() - 1) return null;
		String domain = address.substring(at + 1).trim().toLowerCase();
		if (domain.isEmpty() || domain.contains(" ") || domain.contains("@")) return null;
		return domain;
	}

	private static int count_unquoted(String text, char target) {
		int count = 0;
		boolean in_quote = false;
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			if (c == '"') in_quote = in_quote == false;
			else if (c == target && in_quote == false) count++;
		}
		return count;
	}

	private static String strip_comments(String text) {
		StringBuilder out = new StringBuilder();
		int depth = 0;
		boolean in_quote = false;
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			if (in_quote) {
				out.append(c);
				if (c == '"') in_quote = false;
				continue;
			}
			if (c == '"') {
				in_quote = true;
				out.append(c);
			} else if (c == '(') {
				depth++;
			} else if (c == ')') {
				if (depth > 0) depth--;
			} else if (depth == 0) {
				out.append(c);
			}
		}
		return out.toString();
	}

	/**
	 * _dmarcレコードを取得する。Fromドメインに無ければ組織ドメインを見る。
	 * レコードが無い・無効・複数ならnull。
	 */
	public static Fetched fetch(String from_domain) {
		//途中の取得でDNSエラーが起きたら、後の取得が成功してもtemperrorとして残す
		boolean dns_error = false;
		Record record = fetch_at(from_domain);
		if (DNS.last_lookup_error()) dns_error = true;
		if (record != null) return new Fetched(record, from_domain, false, dns_error);

		String org = OrgDomain.of(from_domain);
		if (org.equalsIgnoreCase(from_domain) == false) {
			record = fetch_at(org);
			if (DNS.last_lookup_error()) dns_error = true;
			if (record != null) return new Fetched(record, org, true, dns_error);
		}
		return new Fetched(null, null, false, dns_error);
	}

	private static Record fetch_at(String domain) {
		Record found = null;
		for (String txt : DNS.get_txt_joined("_dmarc." + domain)) {
			Record parsed = parse_record(txt);
			if (parsed == null) continue;
			if (found != null) return null; //DMARCレコードが複数は無効
			found = parsed;
		}
		return found;
	}

	static Record parse_record(String txt) {
		String[] part_list = txt.split(";", -1);
		if (part_list.length == 0) return null;
		//先頭タグがv=DMARC1でなければ無効
		String first = part_list[0].trim();
		if (first.equalsIgnoreCase("v=DMARC1") == false) return null;

		String p = null;
		String sp = null;
		int pct = 100;
		boolean aspf_strict = false;
		boolean adkim_strict = false;
		String rua = null;

		for (int i = 1; i < part_list.length; i++) {
			String part = part_list[i].trim();
			int eq = part.indexOf('=');
			if (eq < 0) continue;
			String name = part.substring(0, eq).trim().toLowerCase();
			String value = part.substring(eq + 1).trim();
			switch (name) {
				case "p": p = value.toLowerCase(); break;
				case "sp": sp = value.toLowerCase(); break;
				case "pct": {
					try {
						pct = Integer.parseInt(value);
						if (pct < 0 || pct > 100) pct = 100;
					} catch (NumberFormatException ex) {
						pct = 100;
					}
					break;
				}
				case "aspf": aspf_strict = value.equalsIgnoreCase("s"); break;
				case "adkim": adkim_strict = value.equalsIgnoreCase("s"); break;
				case "rua": rua = value; break;
				default: break; //未知タグは無視
			}
		}

		if (p == null) return null;
		if (p.equals("none") == false && p.equals("quarantine") == false && p.equals("reject") == false) return null;
		if (sp != null && sp.equals("none") == false && sp.equals("quarantine") == false && sp.equals("reject") == false) sp = null;

		return new Record(p, sp, pct, aspf_strict, adkim_strict, rua);
	}

	/**
	 * DMARC評価。SPF/DKIMのどちらかがpass＋アライメントでpass。
	 * レコードが無い場合は、SPF failかつDKIM救済なしのときだけREJECT（SPF単独の方針）。
	 */
	public static Outcome evaluate(String from_domain, Spf.Outcome spf, List<Dkim.VerifyResult> dkim_list) {
		//DNSエラー等で判定できなかった場合は、恒久拒否せず一時失敗にする（送信側の再送に委ねる）
		boolean temperror = spf != null && spf.result() == Spf.Result.TEMPERROR;
		for (Dkim.VerifyResult dkim : dkim_list) {
			if (dkim.result() == Dkim.Result.TEMPERROR) temperror = true;
		}

		boolean dkim_aligned_pass = false;
		boolean dkim_relaxed_pass = false;
		for (Dkim.VerifyResult dkim : dkim_list) {
			if (dkim.result() != Dkim.Result.PASS) continue;
			if (OrgDomain.aligned_relaxed(from_domain, dkim.domain())) dkim_relaxed_pass = true;
		}

		Fetched fetched = fetch(from_domain);
		if (fetched.dns_error()) temperror = true;
		if (fetched.record() == null) {
			if (temperror && dkim_relaxed_pass == false) {
				return new Outcome(false, false, Action.TEMPFAIL, from_domain, null, "temperror (no dmarc record)");
			}
			boolean spf_fail = spf != null && spf.result() == Spf.Result.FAIL;
			if (spf_fail && dkim_relaxed_pass == false) {
				return new Outcome(false, false, Action.REJECT, from_domain, null, "spf fail (no dmarc record)");
			}
			return new Outcome(false, false, Action.DELIVER, from_domain, null, "no dmarc record");
		}

		Record record = fetched.record();
		boolean spf_aligned = false;
		if (spf != null && spf.result() == Spf.Result.PASS) {
			spf_aligned = record.aspf_strict()
				? OrgDomain.aligned_strict(from_domain, spf.domain())
				: OrgDomain.aligned_relaxed(from_domain, spf.domain());
		}

		for (Dkim.VerifyResult dkim : dkim_list) {
			if (dkim.result() != Dkim.Result.PASS) continue;
			boolean aligned = record.adkim_strict()
				? OrgDomain.aligned_strict(from_domain, dkim.domain())
				: OrgDomain.aligned_relaxed(from_domain, dkim.domain());
			if (aligned) dkim_aligned_pass = true;
		}

		if (spf_aligned || dkim_aligned_pass) {
			return new Outcome(true, true, Action.DELIVER, from_domain, fetched.policy_domain(), "aligned pass");
		}

		if (temperror) {
			return new Outcome(true, false, Action.TEMPFAIL, from_domain, fetched.policy_domain(), "temperror");
		}

		String policy = fetched.subdomain() && record.sp() != null ? record.sp() : record.p();
		Action action = policy_action(policy);
		//pct: 適用対象外は一段緩い方針へ
		if (action != Action.DELIVER && ThreadLocalRandom.current().nextInt(100) >= record.pct()) {
			action = action == Action.REJECT ? Action.QUARANTINE : Action.DELIVER;
		}
		return new Outcome(true, false, action, from_domain, fetched.policy_domain(), "policy=" + policy + " pct=" + record.pct());
	}

	private static Action policy_action(String policy) {
		switch (policy) {
			case "reject": return Action.REJECT;
			case "quarantine": return Action.QUARANTINE;
			default: return Action.DELIVER;
		}
	}
}
