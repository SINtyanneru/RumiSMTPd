package jp.rumi_room.smtpd.plugin.dmarc;

/**
 * 組織ドメイン判定の窓口。実体はPublicSuffix（公式PSL）。
 */
public class OrgDomain {
	private final static PublicSuffix PSL = new PublicSuffix();

	/**
	 * PSLの初期化を起動時に強制する（psl_rules.txt欠落を最初のメールでなく起動時に検出する）
	 */
	public static void init() {
		String org = PSL.organizational_domain("mail.example.co.jp");
		if ("example.co.jp".equals(org) == false) {
			throw new IllegalStateException("PSL self-check failed: " + org);
		}
	}

	/**
	 * 組織ドメインを返す（例: mail.example.co.jp → example.co.jp）。
	 * ドメイン自体がパブリックサフィックスのときはそのまま返す。
	 */
	public static String of(String domain) {
		if (domain == null) return null;
		String org = PSL.organizational_domain(domain);
		return org == null ? domain.toLowerCase() : org;
	}

	/**
	 * 緩いアライメント（組織ドメインが同じか）
	 */
	public static boolean aligned_relaxed(String domain_a, String domain_b) {
		return PSL.is_aligned(domain_a, domain_b, false);
	}

	/**
	 * 厳しいアライメント（完全一致か）
	 */
	public static boolean aligned_strict(String domain_a, String domain_b) {
		return PSL.is_aligned(domain_a, domain_b, true);
	}
}
