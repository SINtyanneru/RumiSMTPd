package jp.rumi_room.smtpd.core;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.*;
import java.util.jar.*;

import jp.rumi_room.smtpd.api.PluginEntryPoint;
import jp.rumi_room.smtpd.api.Internal.CoreAPI;
import jp.rumi_room.smtpd.api.Internal.LoggerHook;
import jp.rumi_room.smtpd.api.Internal.SendHook;
import jp.rumi_room.smtpd.core.SMTP.DeliveryWorker;
import jp.rumi_room.smtpd.core.SMTP.LocalHost;
import jp.rumi_room.smtpd.core.SMTP.SMTPServer;
import jp.rumi_room.smtpd.core.SMTP.SendQueue;
import su.rumishistem.rumi_java_logger.*;

public class Main {
	public static RumiJavaLogger logger;

	public static void main(String[] args) throws IOException {
		logger = new RumiJavaLogger();

		Config.load();

		try {
			logger.hijack_std(SeverityLevel.Debug);
		} catch (Exception ex) {
			ex.printStackTrace();
			System.exit(1);
		}

		CoreAPI.set_logger_info_hook(new LoggerHook() {
			@Override
			public void hook(String id, String text) {
				logger.print(SeverityLevel.Informational, "[ " + id + " ] " + text);
			}
		});

		CoreAPI.set_logger_ok_hook(new LoggerHook() {
			@Override
			public void hook(String id, String text) {
				logger.print(SeverityLevel.Ok, "[ " + id + " ] " + text);
			}
		});

		CoreAPI.set_logger_failed_hook(new LoggerHook() {
			@Override
			public void hook(String id, String text) {
				logger.print(SeverityLevel.Error, "[ " + id + " ] " + text);
			}
		});

		CoreAPI.set_send_hook(new SendHook() {
			@Override
			public boolean send(String from, List<String> rcpt_list, byte[] data) {
				return SendQueue.enqueue(from, rcpt_list, data);
			}
		});
		//HELO名はConfig.iniのGENERAL.HOSTNAME（空ならホスト名の自動取得）
		if (Config.General.Hostname.equals("")) {
			CoreAPI.hostname = LocalHost.name();
		} else {
			CoreAPI.hostname = Config.General.Hostname;
		}

		//起動時にEHLO名を残す（古いjarのまま起動していないかをjournalで確かめられるように）
		logger.print(SeverityLevel.Ok, "EHLO名: " + CoreAPI.hostname);

		CoreAPI.dkim_config_list = Config.Dkim.entry_list.stream()
			.map(e -> new jp.rumi_room.smtpd.api.DkimConfig(e.domain(), e.selector(), e.key_path()))
			.toList();
		CoreAPI.dmarc_rua = Config.Dmarc.Rua;

		logger.print(SeverityLevel.Ok, "APIを初期化しました");

		try {
			load_plugin();
		} catch (IOException ex) {
			//プラグイン無しで劣化起動しない（DMARC・メールボックス無しで受け付けてしまうため）
			ex.printStackTrace();
			logger.print(SeverityLevel.Error, "プラグイン読み込みエラー");
			System.exit(1);
		}

		logger.print(SeverityLevel.Ok, "ﾌﾟﾗｸﾞｲﾝを初期化しました");

		if (Config.TransferSMTP.Enable) {
			SMTPServer.start(Config.TransferSMTP.Port, Config.TransferSMTP.PoolSize, false,
				Config.TransferSMTP.Host, TlsUtil.parse_mode(Config.TransferSMTP.Tls),
				ssl_context(Config.TransferSMTP.Certificate, Config.TransferSMTP.CertificateKey, Config.TransferSMTP.Tls));
		}
		if (Config.DeriverSMTP.Enable) {
			SMTPServer.start(Config.DeriverSMTP.Port, Config.DeriverSMTP.PoolSize, true,
				Config.DeriverSMTP.Host, TlsUtil.parse_mode(Config.DeriverSMTP.Tls),
				ssl_context(Config.DeriverSMTP.Certificate, Config.DeriverSMTP.CertificateKey, Config.DeriverSMTP.Tls));
		}
		//配送ワーカーはキューとバウンス配送のため常時起動
		DeliveryWorker.start();
		if (Config.POP.Enable) {
			new Pop3Server(Config.POP.Port, Config.POP.PoolSize, Config.POP.Host,
				TlsUtil.parse_mode(Config.POP.Tls),
				ssl_context(Config.POP.Certificate, Config.POP.CertificateKey, Config.POP.Tls)).start();
		}
		if (Config.IMAP.Enable) {
			new ImapServer(Config.IMAP.Port, Config.IMAP.PoolSize, Config.IMAP.Host,
				TlsUtil.parse_mode(Config.IMAP.Tls),
				ssl_context(Config.IMAP.Certificate, Config.IMAP.CertificateKey, Config.IMAP.Tls)).start();
		}
	}

	/**
	 * TLSを使うサーバー向けにSSLContextを作る（証明書はサーバー個別指定）
	 */
	private static javax.net.ssl.SSLContext ssl_context(String certificate, String certificate_key, String tls) {
		if (TlsUtil.parse_mode(tls) == TlsUtil.Mode.PLAIN) return null;
		if (certificate.equals("") || certificate_key.equals("")) {
			logger.print(SeverityLevel.Error, "TLSを使うのに証明書（CERTIFICATE/CERTIFICATE_KEY）が設定されていません");
			System.exit(1);
		}
		return TlsUtil.load_context(certificate, certificate_key);
	}

	/**
	 * プラグインディレクトリを走査してプラグインを読み込む
	 */
	private static void load_plugin() throws IOException {
		Path plugin_dir = Path.of("plugin");
		DirectoryStream<Path> stream = Files.newDirectoryStream(plugin_dir);

		try {
			//全ディレクトリ走査
			for (Path path : stream) {
				if (Files.isDirectory(path) == false) continue;
				//jarファイルを見つけてくる
				Optional<Path> jar_path = get_any_jar(path);
				if (jar_path.isEmpty()) continue;

				//メインクラス名を見つけてくる
				Optional<String> main_class_name = Optional.empty();
				JarFile jar = new JarFile(jar_path.get().toFile());
				try {
					Manifest manifest = jar.getManifest();
					main_class_name = Optional.ofNullable(manifest.getMainAttributes().getValue(Attributes.Name.MAIN_CLASS));
				} finally {
					jar.close();
				}

				if (main_class_name.isEmpty()) {
					logger.print(SeverityLevel.Error, "ﾌﾟﾗｸﾞｲﾝの読み込みに失敗: " + jar_path.get() + " -> Main-Classがありません。");
					System.exit(1);
				}

				//jarを読み込んでメインクラスを実行
				URLClassLoader loader = new URLClassLoader(new URL[] { jar_path.get().toFile().toURI().toURL() }, Main.class.getClassLoader());
				try {
					Object main_class_obj = loader.loadClass(main_class_name.get()).getDeclaredConstructor().newInstance();
					if ((main_class_obj instanceof PluginEntryPoint) == false) {
						logger.print(SeverityLevel.Error, "ﾌﾟﾗｸﾞｲﾝの読み込みに失敗: " + jar_path.get() + " -> ﾒｲﾝｸﾗｽがPluginEntryPointではありません。");
						System.exit(1);
					}

					//プラグイン起動
					PluginEntryPoint entry = (PluginEntryPoint) main_class_obj;
					CoreAPI.loading_plugin_directory = path;
					try {
						entry.start();
					} finally {
						CoreAPI.loading_plugin_directory = null;
					}

					logger.print(SeverityLevel.Ok, "ﾌﾟﾗｸﾞｲﾝを読み込みました: " + jar_path.get());

					Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
						@Override
						public void run() {
							entry.exit();

							try {
								loader.close();
							} catch (IOException ex) {
								//まあ無視でいいだろう(た、たぶん)
							}
						}
					}));
				} catch (Exception ex) {
					ex.printStackTrace();
					logger.print(SeverityLevel.Error, "ﾌﾟﾗｸﾞｲﾝの読み込みに失敗: " + jar_path.get());
					System.exit(1);
				}
			}
		} finally {
			stream.close();
		}
	}

	/**
	 * ディレクトリ内のjarファイルを取得する
	 */
	private static Optional<Path> get_any_jar(Path dir) throws IOException {
		Path jar_path = null;
		DirectoryStream<Path> stream = Files.newDirectoryStream(dir, "*.jar");
		try {
			for (Path path : stream) {
				if (jar_path != null) {
					//古いjarと新しいjarが混ざると不定のものを掴むため、曖昧な配置はエラーにする
					throw new IOException("プラグインディレクトリにjarが複数あります: " + dir);
				}
				jar_path = path;
			}
		} finally {
			stream.close();
		}

		return Optional.ofNullable(jar_path);
	}
}
