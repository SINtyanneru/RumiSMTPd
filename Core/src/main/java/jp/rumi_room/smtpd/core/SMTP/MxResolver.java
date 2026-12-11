package jp.rumi_room.smtpd.core.SMTP;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Hashtable;
import java.util.List;

import javax.naming.NameNotFoundException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;

/**
 * 宛先ドメインのMX解決。
 * MXが無ければドメイン自体へ送る（A/AAAAフォールバック）。
 */
public class MxResolver {
	public record MxHost(String host, int port) {}

	/**
	 * ドメインの配送先を優先順に返す
	 */
	public static List<MxHost> resolve(String domain) {
		//テスト用: システムプロパティ rumismtpd.mx.test=host:port で全ドメインを差し替える
		String test = System.getProperty("rumismtpd.mx.test");
		if (test != null) {
			List<MxHost> list = new ArrayList<MxHost>();
			String[] field_list = test.split(":", 2);
			int port = field_list.length == 2 ? Integer.parseInt(field_list[1]) : 25;
			list.add(new MxHost(field_list[0], port));
			return list;
		}

		List<MxHost> list = new ArrayList<MxHost>();
		try {
			Hashtable<String, String> env = new Hashtable<String, String>();
			env.put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory");
			DirContext ctx = new InitialDirContext(env);
			try {
				Attributes attrs = ctx.getAttributes("dns:///" + domain, new String[] { "MX" });
				Attribute mx = attrs.get("MX");
				if (mx != null) {
					List<String[]> record_list = new ArrayList<String[]>();
					for (int i = 0; i < mx.size(); i++) {
						//形式は "優先度 ホスト名."
						String[] field_list = mx.get(i).toString().trim().split("\\s+");
						if (field_list.length == 2) record_list.add(field_list);
					}
					record_list.sort(new Comparator<String[]>() {
						@Override
						public int compare(String[] a, String[] b) {
							return Integer.compare(Integer.parseInt(a[0]), Integer.parseInt(b[0]));
						}
					});
					for (String[] field_list : record_list) {
						String host = field_list[1];
						if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
						//Null MX（RFC 7505: "0 ."）はメールを受け付けない宣言なので恒久失敗
						if (host.isEmpty()) return list;
						list.add(new MxHost(host, 25));
					}
				}
			} finally {
				ctx.close();
			}
		} catch (NameNotFoundException ex) {
			//ドメイン自体が無い → 恒久失敗（空リストを返す）
			return list;
		} catch (Exception ex) {
			//DNS一時エラー等は下のフォールバックへ（接続失敗として再試行される）
		}

		if (list.isEmpty()) {
			list.add(new MxHost(domain, 25));
		}
		return list;
	}
}
