package jp.rumi_room.smtpd.core.SMTP;

import java.net.InetAddress;

/**
 * このサーバーのホスト名（EHLOやバウンスの差出人に使う）。
 */
public class LocalHost {
	private static String name;

	public static synchronized String name() {
		if (name == null) {
			try {
				name = InetAddress.getLocalHost().getHostName();
			} catch (Exception ex) {
				name = "localhost";
			}
		}
		return name;
	}
}
