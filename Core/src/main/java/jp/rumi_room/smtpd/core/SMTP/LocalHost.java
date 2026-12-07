package jp.rumi_room.smtpd.core.SMTP;

import java.net.InetAddress;

import jp.rumi_room.smtpd.api.Internal.CoreAPI;

/**
 * このサーバーのホスト名（EHLOやバウンスの差出人に使う）。
 * Config.iniのGENERAL.HOSTNAMEが設定されていればそれを優先する。
 */
public class LocalHost {
	private static String name;

	public static synchronized String name() {
		if (CoreAPI.hostname != null && CoreAPI.hostname.equals("") == false) {
			return CoreAPI.hostname;
		}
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
