/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_privacy.h"

#include "core/application.h"
#include "data/data_peer.h"
#include "data/data_session.h"
#include "ext/safegram_archive.h"
#include "ext/safegram_metadata.h"
#include "ext/safegram_settings.h"
#include "history/history.h"
#include "lang/lang_keys.h"
#include "main/main_account.h"
#include "main/main_domain.h"
#include "main/main_session.h"
#include "settings.h"
#include "settings/settings_common.h"
#include "storage/storage_domain.h"
#include "ui/boxes/confirm_box.h"
#include "ui/layers/generic_box.h"
#include "ui/vertical_list.h"
#include "ui/widgets/buttons.h"
#include "ui/widgets/fields/input_field.h"
#include "ui/widgets/labels.h"
#include "ui/wrap/vertical_layout.h"
#include "window/window_session_controller.h"

#include "styles/style_layers.h"
#include "styles/style_menu_icons.h"
#include "styles/style_settings.h"

#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QRegularExpression>
#include <QtCore/QUrl>
#include <QtCore/QUrlQuery>
#include <QtNetwork/QHostAddress>

#include <set>

namespace SafeGram {
namespace {

[[nodiscard]] bool IsTrackingParam(const QString &key) {
	const auto k = key.toLower();
	if (k.startsWith(u"utm_"_q) || k.startsWith(u"mtm_"_q) || k.startsWith(u"pk_"_q)) {
		return true;
	}
	static const std::set<QString> kExact = {
		u"fbclid"_q,
		u"gclid"_q,
		u"dclid"_q,
		u"gbraid"_q,
		u"wbraid"_q,
		u"yclid"_q,
		u"mc_cid"_q,
		u"mc_eid"_q,
		u"igshid"_q,
		u"si"_q,
		u"ref_src"_q,
		u"ref_url"_q,
		u"spm"_q,
		u"feature"_q,
		u"pp"_q,
		u"s"_q,
	};
	return kExact.contains(k);
}

void ShowSetPinBox(
		not_null<Window::SessionController*> controller,
		bool isDuress) {
	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(isDuress
			? u"Set Duress Wipe PIN"_q
			: u"Set Hidden Vault PIN"_q));
		const auto container = box->verticalLayout();

		container->add(
			object_ptr<Ui::FlatLabel>(
				container,
				isDuress
					? u"Entering this decoy PIN in the Vault prompt immediately wipes SafeGram local data and logs out active sessions."_q
					: u"Used to unlock Hidden Chats Vault. Minimum 4 characters."_q,
				st::boxLabel),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto field = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"Enter PIN (min 4 chars)"_q)),
			st::boxRowPadding);
		field->setMaxLength(32);

		const auto save = [=] {
			const auto pin = field->getLastText().trimmed();
			if (pin.size() < 4) {
				controller->showToast(u"PIN must be at least 4 characters."_q);
				return;
			}
			const auto ok = isDuress
				? ArchiveStore::Instance().setDuressPin(pin)
				: ArchiveStore::Instance().setVaultPin(pin);
			box->closeBox();
			controller->showToast(ok
				? (isDuress ? u"Duress PIN saved."_q : u"Vault PIN saved."_q)
				: u"Could not save PIN."_q);
		};
		field->submits() | rpl::on_next([=] { save(); }, box->lifetime());

		box->addButton(tr::lng_settings_save(), save);
		box->addButton(tr::lng_cancel(), [=] { box->closeBox(); });
		box->setFocusCallback([=] { field->setFocusFast(); });
	}));
}

} // namespace

QString StripTrackingParams(const QString &url) {
	QUrl parsed(url);
	if (!parsed.isValid() || !parsed.hasQuery()) {
		return url;
	}
	const auto scheme = parsed.scheme().toLower();
	if (scheme != u"http"_q && scheme != u"https"_q) {
		return url;
	}
	QUrlQuery query(parsed);
	const auto items = query.queryItems(QUrl::FullyEncoded);
	QList<std::pair<QString, QString>> kept;
	kept.reserve(items.size());
	auto removed = false;
	for (const auto &pair : items) {
		if (IsTrackingParam(pair.first)) {
			removed = true;
		} else {
			kept.push_back(pair);
		}
	}
	if (!removed) {
		return url;
	}
	QUrlQuery cleaned;
	cleaned.setQueryItems(kept);
	parsed.setQuery(cleaned);
	return QString::fromUtf8(parsed.toEncoded());
}

QString DetectPhishingRisk(const QString &url) {
	const QUrl parsed(url);
	if (!parsed.isValid()) {
		return QString();
	}
	const auto scheme = parsed.scheme().toLower();
	if (scheme != u"http"_q && scheme != u"https"_q) {
		return QString();
	}
	if (!parsed.userInfo().isEmpty()) {
		return u"Link contains embedded '@' credentials that can disguise the real destination host."_q;
	}
	const auto asciiHost = QString::fromLatin1(
		parsed.host(QUrl::FullyEncoded).toLatin1());
	if (asciiHost.contains(u"xn--"_q, Qt::CaseInsensitive)) {
		return u"Link uses a Punycode / IDN domain (possible homograph lookalike)."_q;
	}
	QHostAddress ip;
	if (!asciiHost.isEmpty() && ip.setAddress(asciiHost)) {
		return u"Link points directly to a raw IP address instead of a domain name."_q;
	}
	const auto unicodeHost = parsed.host(QUrl::DecodeReserved);
	auto hasLatin = false;
	auto hasCyrillicOrGreek = false;
	for (const auto ch : unicodeHost) {
		const auto script = ch.script();
		if (script == QChar::Script_Latin) {
			hasLatin = true;
		} else if (script == QChar::Script_Cyrillic
			|| script == QChar::Script_Greek) {
			hasCyrillicOrGreek = true;
		}
	}
	if (hasLatin && hasCyrillicOrGreek) {
		return u"Link mixes Latin with Cyrillic/Greek characters (homograph spoofing risk)."_q;
	}
	return QString();
}

QString DetectLeakedSecret(const QString &text) {
	if (text.size() < 16) {
		return QString();
	}
	struct Pattern {
		QRegularExpression re;
		const char *label;
	};
	static const std::vector<Pattern> kPatterns = {
		{ QRegularExpression(u"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"_q), "Private Key Block" },
		{ QRegularExpression(u"\\bAKIA[0-9A-Z]{16}\\b"_q), "AWS Access Key" },
		{ QRegularExpression(u"\\bgh[pousr]_[A-Za-z0-9_]{36,}\\b"_q), "GitHub Token" },
		{ QRegularExpression(u"\\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\\b"_q), "OpenAI / API Secret Key" },
		{ QRegularExpression(u"\\bAIza[0-9A-Za-z_-]{35}\\b"_q), "Google API Key" },
		{ QRegularExpression(u"\\bxox[baprs]-[0-9A-Za-z-]{16,}\\b"_q), "Slack Token" },
		{ QRegularExpression(u"\\b\\d{8,10}:[A-Za-z0-9_-]{35}\\b"_q), "Telegram Bot Token" },
	};
	for (const auto &p : kPatterns) {
		if (p.re.match(text).hasMatch()) {
			return QString::fromLatin1(p.label);
		}
	}
	return QString();
}

QByteArray StripJpegMetadata(const QByteArray &jpegBytes) {
	const auto size = jpegBytes.size();
	if (size < 4
		|| static_cast<unsigned char>(jpegBytes[0]) != 0xFF
		|| static_cast<unsigned char>(jpegBytes[1]) != 0xD8) {
		return jpegBytes;
	}
	QByteArray out;
	out.reserve(size);
	out.append(jpegBytes.constData(), 2);

	int pos = 2;
	while (pos + 2 <= size) {
		if (static_cast<unsigned char>(jpegBytes[pos]) != 0xFF) {
			return jpegBytes;
		}
		while (pos < size && static_cast<unsigned char>(jpegBytes[pos]) == 0xFF) {
			++pos;
		}
		if (pos >= size) {
			break;
		}
		const auto marker = static_cast<unsigned char>(jpegBytes[pos++]);
		if (marker == 0xD9) {
			out.append(char(0xFF));
			out.append(char(0xD9));
			break;
		}
		if (marker == 0xDA) {
			// Start of Scan: copy marker and all remaining image payload verbatim.
			out.append(char(0xFF));
			out.append(char(0xDA));
			out.append(jpegBytes.constData() + pos, size - pos);
			return out;
		}
		if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
			out.append(char(0xFF));
			out.append(char(marker));
			continue;
		}
		if (pos + 2 > size) {
			return jpegBytes;
		}
		const auto segLen = (int(static_cast<unsigned char>(jpegBytes[pos])) << 8)
			| int(static_cast<unsigned char>(jpegBytes[pos + 1]));
		if (segLen < 2 || pos + segLen > size) {
			return jpegBytes;
		}
		// Strip EXIF/XMP/ICC/APP1..APP15 (0xE1..0xEF) and COM (0xFE).
		const auto strip = (marker >= 0xE1 && marker <= 0xEF) || (marker == 0xFE);
		if (!strip) {
			out.append(char(0xFF));
			out.append(char(marker));
			out.append(jpegBytes.constData() + pos, segLen);
		}
		pos += segLen;
	}
	return out.size() >= 4 ? out : jpegBytes;
}

QString AnonymizeFilename(const QString &originalName, const QString &mime) {
	const auto m = mime.toLower();
	const auto ext = QFileInfo(originalName).suffix().toLower();
	if (m.startsWith(u"image/"_q)) {
		return u"photo."_q + (ext.isEmpty() ? u"jpg"_q : ext);
	}
	if (m.startsWith(u"video/"_q)) {
		return u"video."_q + (ext.isEmpty() ? u"mp4"_q : ext);
	}
	if (m.startsWith(u"audio/"_q)) {
		return u"audio."_q + (ext.isEmpty() ? u"ogg"_q : ext);
	}
	return ext.isEmpty() ? u"file.bin"_q : (u"file."_q + ext);
}

void RefreshVaultDialogVisibility() {
	if (!Core::IsAppLaunched()) {
		return;
	}
	for (const auto &entry : Core::App().domain().accounts()) {
		if (!entry.account || !entry.account->sessionExists()) {
			continue;
		}
		auto &session = entry.account->session();
		const auto accountId = session.userId().bare;
		for (const auto &key : ArchiveStore::Instance().vaultPeers(accountId)) {
			if (const auto history = session.data().historyLoaded(PeerId(key.peerId))) {
				history->updateChatListExistence();
			}
		}
	}
}

void TriggerKaboomWipe(Window::SessionController *controller) {
	ArchiveStore::Instance().wipeAll();
	const auto base = cWorkingDir();
	if (!base.isEmpty()) {
		QFile::remove(base + u"tdata/safegram/settings.json"_q);
	}
	if (Core::IsAppLaunched()) {
		for (const auto &entry : Core::App().domain().accounts()) {
			if (entry.account && entry.account->sessionExists()) {
				entry.account->logOut();
			}
		}
	}
	if (controller) {
		controller->showToast(u"SafeGram Kaboom wipe executed."_q);
	}
}

void ShowPrivacyCheckupBox(not_null<Window::SessionController*> controller) {
	const auto &sg = Settings::Instance();
	const auto hasLocalPasscode = Core::App().domain().local().hasLocalPasscode();
	const auto row = [](const QString &name, bool ok, const QString &hint) {
		return u"%1 %2 — %3"_q
			.arg(ok ? u"[ON]"_q : u"[OFF]"_q)
			.arg(name)
			.arg(hint);
	};

	QStringList lines;
	lines.push_back(row(
		u"Telegram Local Passcode"_q,
		hasLocalPasscode,
		hasLocalPasscode
			? u"Protects tdata and SafeGram SGA2 archive at rest"_q
			: u"Set a Local Passcode in Privacy & Security to lock archive at rest"_q));
	lines.push_back(row(
		u"Streamer Mode"_q,
		sg.streamerMode(),
		sg.streamerCaptureBlock()
			? u"Capture block + non-clickable phone/IP redaction"_q
			: u"Hides notifications, phones & session IPs"_q));
	lines.push_back(row(
		u"Force Relay Calls (Hide IP)"_q,
		sg.forceRelayCalls(),
		u"Disables peer-to-peer direct IP exposure in calls"_q));
	lines.push_back(row(
		u"URL Tracker Stripper"_q,
		sg.stripUrlTrackers(),
		u"Removes utm_*, fbclid, gclid, si parameters on link open"_q));
	lines.push_back(row(
		u"Phishing / Homograph Link Guard"_q,
		sg.phishingLinkWarning(),
		u"Warns on Punycode, mixed-script, raw IP, and '@' spoof links"_q));
	lines.push_back(row(
		u"Paste-Secret Warning"_q,
		sg.pasteSecretWarning(),
		u"Warns before pasting API keys, tokens, or private keys"_q));
	lines.push_back(row(
		u"EXIF Metadata Strip + Anonymous Filenames"_q,
		sg.stripUploadMetadata() || sg.anonymousFilenames(),
		u"Sanitizes uploaded photos and filenames"_q));
	lines.push_back(row(
		u"Hidden Chats PIN Vault"_q,
		sg.hiddenChatsVaultEnabled(),
		ArchiveStore::Instance().hasVaultPin()
			? u"PIN configured"_q
			: u"No Vault PIN set"_q));

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"SafeGram Privacy Checkup"_q));
		const auto container = box->verticalLayout();
		const auto lbl = container->add(
			object_ptr<Ui::FlatLabel>(
				container,
				lines.join(u"\n\n"_q),
				st::boxLabel),
			st::boxRowPadding);
		lbl->setSelectable(true);
		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
	}));
}

void ShowVaultManagerBox(not_null<Window::SessionController*> controller) {
	const auto accountId = controller->session().userId().bare;
	auto &archive = ArchiveStore::Instance();
	const auto unlocked = archive.isVaultUnlocked();
	const auto hasPin = archive.hasVaultPin();
	const auto hasDuress = archive.hasDuressPin();
	const auto hidden = archive.vaultPeers(accountId);

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Hidden Chats PIN Vault"_q));
		const auto container = box->verticalLayout();

		if (!hasPin) {
			container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					u"Set a Vault PIN to hide selected chats from the chat list and notifications. Right-click any chat → Hide in PIN Vault."_q,
					st::boxLabel),
				st::boxRowPadding);
			Ui::AddSkip(container);
			const auto setPinBtn = ::Settings::AddButtonWithIcon(
				container,
				rpl::single(u"Set Vault PIN"_q),
				st::settingsButtonNoIcon);
			setPinBtn->addClickHandler([=] {
				box->closeBox();
				ShowSetPinBox(controller, false);
			});
		} else if (!unlocked) {
			container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					u"Vault is locked (%1 hidden chats). Enter your Vault PIN to reveal hidden chats for this session."_q
						.arg(hidden.size()),
					st::boxLabel),
				st::boxRowPadding);
			Ui::AddSkip(container);

			const auto pinField = container->add(
				object_ptr<Ui::InputField>(
					container,
					st::defaultInputField,
					rpl::single(u"Enter Vault PIN"_q)),
				st::boxRowPadding);
			pinField->setMaxLength(32);

			const auto submit = [=] {
				const auto res = ArchiveStore::Instance().checkVaultPin(
					pinField->getLastText().trimmed());
				if (res == ArchiveStore::PinCheckResult::DuressTriggered) {
					box->closeBox();
					TriggerKaboomWipe(controller);
				} else if (res == ArchiveStore::PinCheckResult::Unlocked) {
					RefreshVaultDialogVisibility();
					box->closeBox();
					ShowVaultManagerBox(controller);
				} else {
					controller->showToast(u"Incorrect PIN."_q);
				}
			};
			pinField->submits() | rpl::on_next([=] { submit(); }, box->lifetime());
			box->addButton(rpl::single(u"Unlock"_q), submit);
			box->setFocusCallback([=] { pinField->setFocusFast(); });
		} else {
			container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					u"Vault unlocked (%1 hidden chats)."_q.arg(hidden.size()),
					st::boxLabel),
				st::boxRowPadding);
			Ui::AddSkip(container);

			auto &owner = controller->session().data();
			for (const auto &k : hidden) {
				const auto peer = owner.peerLoaded(PeerId(k.peerId));
				const auto name = peer
					? peer->name()
					: FormatPeerId(PeerId(k.peerId));
				const auto openBtn = ::Settings::AddButtonWithIcon(
					container,
					rpl::single(u"Open: "_q + name),
					st::settingsButton,
					{ &st::menuIconChatBubble });
				openBtn->addClickHandler([=] {
					box->closeBox();
					controller->showPeerHistory(PeerId(k.peerId));
				});
			}

			Ui::AddDivider(container);

			const auto lockBtn = ::Settings::AddButtonWithIcon(
				container,
				rpl::single(u"Lock Vault Now"_q),
				st::settingsButtonNoIcon);
			lockBtn->addClickHandler([=] {
				ArchiveStore::Instance().lockVault();
				RefreshVaultDialogVisibility();
				box->closeBox();
				controller->showToast(u"Hidden Chats Vault locked."_q);
			});

			const auto changePinBtn = ::Settings::AddButtonWithIcon(
				container,
				rpl::single(u"Change Vault PIN"_q),
				st::settingsButtonNoIcon);
			changePinBtn->addClickHandler([=] {
				box->closeBox();
				ShowSetPinBox(controller, false);
			});

			const auto duressBtn = ::Settings::AddButtonWithIcon(
				container,
				rpl::single(hasDuress
					? u"Change Duress Wipe PIN"_q
					: u"Set Duress Wipe PIN (Optional)"_q),
				st::settingsButtonNoIcon);
			duressBtn->addClickHandler([=] {
				box->closeBox();
				ShowSetPinBox(controller, true);
			});

			if (hasDuress) {
				const auto clearDuress = ::Settings::AddButtonWithIcon(
					container,
					rpl::single(u"Remove Duress PIN"_q),
					st::settingsButtonNoIcon);
				clearDuress->addClickHandler([=] {
					ArchiveStore::Instance().clearDuressPin();
					box->closeBox();
					controller->showToast(u"Duress PIN removed."_q);
				});
			}

			const auto clearPin = ::Settings::AddButtonWithIcon(
				container,
				rpl::single(u"Disable Vault PIN"_q),
				st::settingsButtonNoIcon);
			clearPin->addClickHandler([=] {
				ArchiveStore::Instance().clearVaultPin();
				RefreshVaultDialogVisibility();
				box->closeBox();
				controller->showToast(u"Vault PIN removed."_q);
			});
		}

		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
	}));
}

} // namespace SafeGram
