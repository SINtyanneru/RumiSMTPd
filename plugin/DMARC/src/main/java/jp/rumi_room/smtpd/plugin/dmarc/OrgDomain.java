package jp.rumi_room.smtpd.plugin.dmarc;

import java.util.Set;

/**
 * 組織ドメイン（登録可能ドメイン）の判定。
 * Public Suffix Listの完全な代わりではなく、よくある多段サフィックスを内蔵し、
 * 未知のものは末尾ラベルを公開サフィックスとして扱う簡易版。
 */
public class OrgDomain {
	private final static Set<String> MULTI_SUFFIX = Set.of(
		//日本
		"co.jp", "ne.jp", "or.jp", "ac.jp", "ad.jp", "ed.jp", "go.jp", "gr.jp", "lg.jp",
		"geo.jp", "k12.jp",
		//英連邦系
		"co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
		"com.au", "net.au", "org.au", "edu.au", "gov.au",
		"co.nz", "org.nz", "net.nz", "ac.nz",
		"co.za", "org.za", "net.za",
		//アジア
		"com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
		"com.tw", "net.tw", "org.tw", "edu.tw",
		"co.kr", "or.kr", "ne.kr", "ac.kr",
		"com.hk", "net.hk", "org.hk",
		"com.sg", "net.sg", "org.sg",
		"co.in", "net.in", "org.in", "ac.in",
		"com.my", "net.my", "org.my",
		"co.id", "or.id", "ac.id",
		"com.ph", "net.ph", "org.ph",
		"com.vn", "net.vn", "org.vn",
		"co.th", "or.th", "ac.th",
		//南米
		"com.br", "net.br", "org.br", "gov.br",
		"com.mx", "org.mx", "gob.mx",
		"com.ar", "net.ar", "org.ar",
		"com.co", "net.co", "org.co",
		"com.pe", "net.pe", "org.pe",
		"com.ve", "net.ve", "org.ve",
		"com.cl", "net.cl", "org.cl",
		//欧州・その他
		"co.il", "org.il", "net.il", "ac.il",
		"com.tr", "net.tr", "org.tr",
		"com.pl", "net.pl", "org.pl",
		"com.ru", "net.ru", "org.ru",
		"com.ua", "net.ua", "org.ua",
		"co.ke", "or.ke", "ne.ke",
		"com.ng", "net.ng", "org.ng",
		"com.eg", "net.eg", "org.eg",
		"com.pk", "net.pk", "org.pk",
		"com.bd", "net.bd", "org.bd",
		"com.np", "net.np", "org.np",
		"com.lk", "net.lk", "org.lk"
	);

	/**
	 * 組織ドメインを返す（例: mail.example.co.jp → example.co.jp）
	 */
	public static String of(String domain) {
		if (domain == null) return null;
		String d = domain.toLowerCase().trim();
		if (d.endsWith(".")) d = d.substring(0, d.length() - 1);
		String[] label_list = d.split("\\.", -1);
		if (label_list.length <= 2) return d;

		String last2 = label_list[label_list.length - 2] + "." + label_list[label_list.length - 1];
		if (MULTI_SUFFIX.contains(last2)) {
			return label_list[label_list.length - 3] + "." + last2;
		}
		return last2;
	}

	/**
	 * 緩いアライメント（組織ドメインが同じか）
	 */
	public static boolean aligned_relaxed(String domain_a, String domain_b) {
		if (domain_a == null || domain_b == null) return false;
		return of(domain_a).equals(of(domain_b));
	}

	/**
	 * 厳しいアライメント（完全一致か）
	 */
	public static boolean aligned_strict(String domain_a, String domain_b) {
		if (domain_a == null || domain_b == null) return false;
		return domain_a.equalsIgnoreCase(domain_b);
	}
}
