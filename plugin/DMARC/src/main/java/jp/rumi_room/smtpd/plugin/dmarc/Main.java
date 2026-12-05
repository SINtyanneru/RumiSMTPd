package jp.rumi_room.smtpd.plugin.dmarc;

import jp.rumi_room.smtpd.api.PluginEntryPoint;

public class Main implements PluginEntryPoint{
	@Override
	public void start() {
		System.out.println("DMARCプラグインが開始されました");
	}

	@Override
	public void exit() {
		System.out.println("DMARCプラグインが停止されました");
	}
}
