package jp.rumi_room.smtpd.plugin.dmarc;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

/**
 * Public Suffix Listによる組織ドメイン判定（DMARCのアライメント用）。
 * ルールはクラスパス上の psl_rules.txt から読む。
 * 例: organizational_domain("mail.example.co.jp") -> "example.co.jp"
 */
public class PublicSuffix {
	private final Set<String> rule_set = new HashSet<String>();
	private final Set<String> wildcard_set = new HashSet<String>(); //*.kawasaki.jp の "kawasaki.jp" 部分
	private final Set<String> exception_set = new HashSet<String>(); //!city.kawasaki.jp の "city.kawasaki.jp" 部分

	public PublicSuffix() {
		InputStream in = PublicSuffix.class.getResourceAsStream("/psl_rules.txt");
		if (in == null) throw new IllegalStateException("psl_rules.txt が見つかりません");
		try {
			BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
			String line;
			while ((line = reader.readLine()) != null) {
				line = line.trim().toLowerCase();
				if (line.isEmpty()) continue;
				if (line.startsWith("!")) {
					exception_set.add(line.substring(1));
				} else if (line.startsWith("*.")) {
					wildcard_set.add(line.substring(2));
				} else {
					rule_set.add(line);
				}
			}
			reader.close();
		} catch (Exception ex) {
			throw new IllegalStateException("psl_rules.txt の読み込みに失敗しました", ex);
		}
	}

	/**
	 * ドメインのパブリックサフィックスを返す。
	 * 例: public_suffix("www.example.co.jp") -> "co.jp"
	 */
	public String public_suffix(String domain) {
		//空ラベルを含む不正ドメインで範囲外アクセスしない（呼び出し側の構文検証と二重に守る）
		String[] label_list = domain.toLowerCase(java.util.Locale.ROOT).split("\\.", -1);
		if (label_list.length == 0) return domain.toLowerCase(java.util.Locale.ROOT);
		for (String label : label_list) {
			if (label.isEmpty()) return label_list[label_list.length - 1];
		}

		//例外ルールが最優先: !city.kawasaki.jp ならサフィックスは kawasaki.jp（例外の左端を1つ外す）
		for (int i = 0; i < label_list.length; i++) {
			String suffix = join_from(label_list, i);
			if (exception_set.contains(suffix)) {
				return join_from(label_list, i + 1);
			}
		}

		//通常ルールとワイルドカードのうち最長マッチ
		String best = null;
		for (int i = 0; i < label_list.length; i++) {
			String suffix = join_from(label_list, i);
			if (rule_set.contains(suffix)) {
				if (best == null || suffix.length() > best.length()) best = suffix;
			}
			//ワイルドカード: *.kawasaki.jp は「任意の1ラベル + kawasaki.jp」がサフィックス
			if (i + 1 < label_list.length) {
				String parent = join_from(label_list, i + 1);
				if (wildcard_set.contains(parent)) {
					if (best == null || suffix.length() > best.length()) best = suffix;
				}
			}
		}
		if (best != null) return best;

		//既定ルール "*": 右端の1ラベルがサフィックス
		return label_list[label_list.length - 1];
	}

	/**
	 * 組織ドメイン（パブリックサフィックス＋1ラベル）を返す。
	 * ドメイン自体がパブリックサフィックスの場合はnull。
	 */
	public String organizational_domain(String domain) {
		String suffix = public_suffix(domain);
		String lower = domain.toLowerCase(java.util.Locale.ROOT);
		if (lower.equals(suffix)) return null;
		int label_count = suffix.split("\\.", -1).length;
		String[] label_list = lower.split("\\.", -1);
		int start = label_list.length - label_count - 1;
		if (start < 0) return null;
		return join_from(label_list, start);
	}

	/**
	 * DMARCアライメント判定。strict=falseなら組織ドメイン一致で可（緩い判定）。
	 */
	public boolean is_aligned(String from_domain, String auth_domain, boolean strict) {
		if (from_domain == null || auth_domain == null) return false;
		if (strict) {
			return from_domain.equalsIgnoreCase(auth_domain);
		}
		String from_org = organizational_domain(from_domain);
		String auth_org = organizational_domain(auth_domain);
		if (from_org == null || auth_org == null) return false;
		return from_org.equalsIgnoreCase(auth_org);
	}

	private String join_from(String[] label_list, int start) {
		StringBuilder sb = new StringBuilder();
		for (int i = start; i < label_list.length; i++) {
			if (i > start) sb.append('.');
			sb.append(label_list[i]);
		}
		return sb.toString();
	}
}
