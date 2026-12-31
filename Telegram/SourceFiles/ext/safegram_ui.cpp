/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_ui.h"

#include "core/application.h"
#include "data/data_forum.h"
#include "data/data_forum_topic.h"
#include "data/data_peer.h"
#include "data/data_session.h"
#include "ext/safegram_archive.h"
#include "ext/safegram_metadata.h"
#include "ext/safegram_settings.h"
#include "history/history.h"
#include "history/history_item.h"
#include "lang/lang_keys.h"
#include "main/main_account.h"
#include "main/main_domain.h"
#include "main/main_session.h"
#include "settings/settings_common.h"
#include "settings/settings_common_session.h"
#include "ui/boxes/confirm_box.h"
#include "ui/boxes/single_choice_box.h"
#include "ui/layers/generic_box.h"
#include "ui/text/format_values.h"
#include "ui/text/text_utilities.h"
#include "ui/vertical_list.h"
#include "ui/widgets/buttons.h"
#include "ui/widgets/fields/input_field.h"
#include "ui/widgets/labels.h"
#include "ui/wrap/vertical_layout.h"
#include "window/window_session_controller.h"

#include "styles/style_layers.h"
#include "styles/style_menu_icons.h"
#include "styles/style_settings.h"

#include <QtCore/QDateTime>
#include <QtGui/QClipboard>
#include <QtGui/QGuiApplication>

namespace SafeGram {
namespace {

[[nodiscard]] QString FormatEpoch(int64 epochSecs) {
	if (epochSecs <= 0) {
		return u"Unknown time"_q;
	}
	return QDateTime::fromSecsSinceEpoch(epochSecs)
		.toString(u"yyyy-MM-dd HH:mm:ss"_q);
}

[[nodiscard]] QString FormatRetentionLabel(int days) {
	if (days <= 0) {
		return u"Forever"_q;
	}
	return QString::number(days) + u" days"_q;
}

[[nodiscard]] QString FormatDeletedOpacityLabel(int percent) {
	return (percent >= 100)
		? u"100% (Off)"_q
		: (QString::number(percent) + '%');
}

[[nodiscard]] QString FormatDeletedLabelSummary(const QString &label) {
	return label.isEmpty() ? u"Hidden"_q : label;
}

[[nodiscard]] QString FormatLocalMuteRemaining(int64 until) {
	if (!until) {
		return u"Muted forever (local)"_q;
	}
	const auto remaining = until - QDateTime::currentSecsSinceEpoch();
	if (remaining <= 60) {
		return u"Less than 1 minute remaining (local)"_q;
	}
	return u"%1 remaining (local)"_q.arg(
		Ui::FormatMuteFor(float64(remaining)));
}

void RefreshDeletedMessageViews() {
	const auto &archive = ArchiveStore::Instance();
	for (const auto &entry : Core::App().domain().accounts()) {
		if (!entry.account || !entry.account->sessionExists()) {
			continue;
		}
		auto &session = entry.account->session();
		auto &owner = session.data();
		const auto records = archive.deletedForAccount(
			session.userId().bare);
		for (const auto &rec : records) {
			if (const auto item = owner.message(
					PeerId(rec.peerId),
					MsgId(rec.msgId))) {
				owner.notifyItemDataChange(item);
			}
		}
	}
}

void ShowDeletedLabelBox(not_null<Window::SessionController*> controller) {
	const auto current = Settings::Instance().deletedLabel();
	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Deleted Message Label"_q));
		const auto container = box->verticalLayout();

		container->add(
			object_ptr<Ui::FlatLabel>(
				container,
				u"Shown next to timestamps on locally kept deleted messages. Leave empty to hide the label."_q,
				st::boxLabel),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto field = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"e.g. [Deleted] (leave empty to hide)"_q),
				current),
			st::boxRowPadding);
		field->setMaxLength(32);

		const auto save = [=] {
			Settings::Instance().setDeletedLabel(field->getLastText());
			RefreshDeletedMessageViews();
			box->closeBox();
			controller->showToast(u"Deleted message label updated."_q);
		};
		field->submits() | rpl::on_next([=] {
			save();
		}, box->lifetime());

		box->addButton(tr::lng_settings_save(), save);
		box->addButton(tr::lng_cancel(), [=] { box->closeBox(); });
		box->addLeftButton(rpl::single(u"Reset"_q), [=] {
			Settings::Instance().setDeletedLabel(u"[Deleted]"_q);
			RefreshDeletedMessageViews();
			box->closeBox();
			controller->showToast(u"Deleted message label reset to [Deleted]."_q);
		});
		box->setFocusCallback([=] { field->setFocusFast(); });
	}));
}

void ShowLocallyMutedBox(not_null<Window::SessionController*> controller) {
	const auto accountId = controller->session().userId().bare;
	const auto items = Settings::Instance().activeLocalMutes(accountId);

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Locally Muted Chats"_q));
		const auto container = box->verticalLayout();

		if (items.empty()) {
			container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					u"No chats are locally muted. Enable Local Mute, then right-click a chat or open its menu → Local Mute."_q,
					st::boxLabel),
				st::boxRowPadding);
		} else {
			auto &owner = controller->session().data();
			for (const auto &rec : items) {
				const auto peer = owner.peerLoaded(PeerId(rec.peerId));
				auto title = peer
					? peer->name()
					: FormatPeerId(PeerId(rec.peerId));
				if (rec.topicRootId != 0) {
					const auto topic = (peer && peer->forum())
						? peer->forum()->topicFor(MsgId(rec.topicRootId))
						: nullptr;
					title += u"  •  "_q + (topic
						? topic->title()
						: (u"Topic #"_q + QString::number(rec.topicRootId)));
				}
				Ui::AddSubsectionTitle(container, rpl::single(title));

				container->add(
					object_ptr<Ui::FlatLabel>(
						container,
						FormatLocalMuteRemaining(rec.until),
						st::boxLabel),
					st::boxRowPadding);

				const auto unmute = ::Settings::AddButtonWithIcon(
					container,
					rpl::single(u"Local Unmute"_q),
					st::settingsButton,
					{ &st::menuIconUnmute });
				unmute->addClickHandler([=] {
					Settings::Instance().clearLocalMute(
						rec.accountId,
						rec.peerId,
						rec.topicRootId);
					box->closeBox();
					ShowLocallyMutedBox(controller);
				});

				Ui::AddDivider(container);
			}
		}

		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
		if (!items.empty()) {
			box->addLeftButton(rpl::single(u"Unmute All"_q), [=] {
				Settings::Instance().clearAllLocalMutes(accountId);
				box->closeBox();
				controller->showToast(u"All local mutes cleared."_q);
			});
		}
	}));
}

[[nodiscard]] QString FormatArchiveSummary(const ArchiveStats &s) {
	const auto kb = (s.diskBytes + 1023) / 1024;
	return u"Encrypted archive (AES-256-GCM + OS Key): %1 deleted, %2 edit logs, %3 bookmarks, %4 excluded chats (%5 KB)."_q
		.arg(s.deletedCount)
		.arg(s.editEntries)
		.arg(s.bookmarksCount)
		.arg(s.excludedPeers)
		.arg(kb);
}

} // namespace

void ShowEditHistoryBox(
		not_null<Window::SessionController*> controller,
		not_null<HistoryItem*> item) {
	const auto accountId = item->history()->session().userId().bare;
	const auto peerId = item->history()->peer->id.value;
	const auto msgId = item->id.bare;
	const auto edits = ArchiveStore::Instance().editsFor(
		accountId,
		peerId,
		msgId);
	const auto currentText = item->originalText().text;

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Local Edit History"_q));
		const auto container = box->verticalLayout();

		if (edits.empty()) {
			container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					u"No previous versions recorded locally for this message."_q,
					st::boxLabel),
				st::boxRowPadding);
		} else {
			int idx = 1;
			for (const auto &entry : edits) {
				Ui::AddSubsectionTitle(
					container,
					rpl::single(u"Version %1  •  Before %2"_q
						.arg(idx++)
						.arg(FormatEpoch(entry.editedAt))));
				const auto lbl = container->add(
					object_ptr<Ui::FlatLabel>(
						container,
						entry.text,
						st::boxLabel),
					st::boxRowPadding);
				lbl->setSelectable(true);
				Ui::AddSkip(container);
				Ui::AddDivider(container);
			}
			Ui::AddSubsectionTitle(
				container,
				rpl::single(u"Current Version"_q));
			const auto cur = container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					currentText.isEmpty() ? u"[Media / Empty text]"_q : currentText,
					st::boxLabel),
				st::boxRowPadding);
			cur->setSelectable(true);
		}

		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
		if (!edits.empty()) {
			box->addLeftButton(rpl::single(u"Copy All"_q), [=] {
				QString out;
				int i = 1;
				for (const auto &e : edits) {
					out += u"[v%1 @ %2]\n%3\n\n"_q
						.arg(i++)
						.arg(FormatEpoch(e.editedAt))
						.arg(e.text);
				}
				out += u"[Current]\n%1\n"_q.arg(currentText);
				if (const auto cb = QGuiApplication::clipboard()) {
					cb->setText(out);
				}
				controller->showToast(u"Edit history copied."_q);
			});
		}
	}));
}

void ShowAddBookmarkBox(
		not_null<Window::SessionController*> controller,
		not_null<HistoryItem*> item) {
	const auto accountId = item->history()->session().userId().bare;
	const auto peer = item->history()->peer;
	const auto peerId = peer->id.value;
	const auto msgId = item->id.bare;
	const auto date = static_cast<int64>(item->date());
	const auto peerTitle = peer->name();
	const auto senderName = item->author()->name();
	auto snippet = item->originalText().text.trimmed();
	if (snippet.isEmpty()) {
		snippet = u"[Media / Attachment]"_q;
	} else if (snippet.size() > 240) {
		snippet = snippet.left(240) + u"..."_q;
	}

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Bookmark Message Locally"_q));
		const auto container = box->verticalLayout();

		container->add(
			object_ptr<Ui::FlatLabel>(
				container,
				u"%1 (%2): %3"_q.arg(senderName, peerTitle, snippet),
				st::boxLabel),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto noteField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				Ui::InputField::Mode::MultiLine,
				rpl::single(u"Optional private note (stored encrypted locally)"_q)),
			st::boxRowPadding);

		const auto save = [=] {
			ArchiveStore::Instance().addBookmark({
				.accountId = accountId,
				.peerId = peerId,
				.msgId = msgId,
				.date = date,
				.createdAt = QDateTime::currentSecsSinceEpoch(),
				.peerTitle = peerTitle,
				.senderName = senderName,
				.snippet = snippet,
				.note = noteField->getLastText().trimmed(),
			});
			box->closeBox();
			controller->showToast(u"Saved to local encrypted bookmarks."_q);
		};
		box->addButton(tr::lng_settings_save(), save);
		box->addButton(tr::lng_cancel(), [=] { box->closeBox(); });
		box->setFocusCallback([=] { noteField->setFocusFast(); });
	}));
}

void ShowBookmarksBox(not_null<Window::SessionController*> controller) {
	const auto accountId = controller->session().userId().bare;
	const auto items = ArchiveStore::Instance().bookmarksForAccount(accountId);

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Local Message Bookmarks"_q));
		const auto container = box->verticalLayout();

		if (items.empty()) {
			container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					u"No local bookmarks yet. Right-click any message → Bookmark Locally."_q,
					st::boxLabel),
				st::boxRowPadding);
		} else {
			for (const auto &rec : items) {
				const auto header = u"%1  •  %2"_q
					.arg(rec.peerTitle.isEmpty()
						? FormatPeerId(PeerId(rec.peerId))
						: rec.peerTitle)
					.arg(FormatEpoch(rec.date));
				Ui::AddSubsectionTitle(container, rpl::single(header));

				QString body = rec.senderName + u": "_q + rec.snippet;
				if (!rec.note.isEmpty()) {
					body += u"\nNote: "_q + rec.note;
				}
				const auto lbl = container->add(
					object_ptr<Ui::FlatLabel>(
						container,
						body,
						st::boxLabel),
					st::boxRowPadding);
				lbl->setSelectable(true);

				const auto jump = ::Settings::AddButtonWithIcon(
					container,
					rpl::single(u"Jump to Message"_q),
					st::settingsButton,
					{ &st::menuIconShowInChat });
				jump->addClickHandler([=] {
					box->closeBox();
					controller->showPeerHistory(
						PeerId(rec.peerId),
						Window::SectionShow::Way::ClearStack,
						MsgId(rec.msgId));
				});

				const auto remove = ::Settings::AddButtonWithIcon(
					container,
					rpl::single(u"Remove Bookmark"_q),
					st::settingsButton,
					{ &st::menuIconLeaveAttention });
				remove->addClickHandler([=] {
					ArchiveStore::Instance().removeBookmark(
						rec.accountId,
						rec.peerId,
						rec.msgId);
					box->closeBox();
					ShowBookmarksBox(controller);
				});

				Ui::AddDivider(container);
			}
		}

		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
	}));
}

void ShowDeletedArchiveBox(
		not_null<Window::SessionController*> controller,
		PeerId filterPeer) {
	const auto accountId = controller->session().userId().bare;
	const auto items = ArchiveStore::Instance().deletedForAccount(
		accountId,
		filterPeer.value);

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(filterPeer
			? u"Deleted Messages (This Chat)"_q
			: u"Local Deleted Messages Archive"_q));
		const auto container = box->verticalLayout();

		if (items.empty()) {
			container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					u"No deleted messages recorded locally."_q,
					st::boxLabel),
				st::boxRowPadding);
		} else {
			constexpr auto kMaxDisplay = 100;
			int shown = 0;
			for (const auto &rec : items) {
				if (++shown > kMaxDisplay) {
					Ui::AddDividerText(
						container,
						rpl::single(u"Showing latest %1 of %2 records."_q
							.arg(kMaxDisplay)
							.arg(items.size())));
					break;
				}
				const auto title = u"%1  •  Deleted %2"_q
					.arg(rec.peerTitle.isEmpty()
						? FormatPeerId(PeerId(rec.peerId))
						: rec.peerTitle)
					.arg(FormatEpoch(rec.deletedAt));
				Ui::AddSubsectionTitle(container, rpl::single(title));

				const auto body = u"%1 (%2):\n%3"_q
					.arg(rec.senderName)
					.arg(FormatEpoch(rec.date))
					.arg(rec.text.isEmpty() ? u"[Media / Non-text message]"_q : rec.text);
				const auto lbl = container->add(
					object_ptr<Ui::FlatLabel>(
						container,
						body,
						st::boxLabel),
					st::boxRowPadding);
				lbl->setSelectable(true);
				Ui::AddSkip(container);
				Ui::AddDivider(container);
			}
		}

		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
	}));
}

} // namespace SafeGram

namespace Settings {
namespace {

class SafeGramSection final : public Section<SafeGramSection> {
public:
	SafeGramSection(
		QWidget *parent,
		not_null<Window::SessionController*> controller);

	[[nodiscard]] rpl::producer<QString> title() override;

private:
	void setupContent();
};

SafeGramSection::SafeGramSection(
	QWidget *parent,
	not_null<Window::SessionController*> controller)
: Section(parent, controller) {
	setupContent();
}

rpl::producer<QString> SafeGramSection::title() {
	return rpl::single(u"SafeGram"_q);
}

void SafeGramSection::setupContent() {
	const auto content = Ui::CreateChild<Ui::VerticalLayout>(this);
	const auto ctrl = controller();
	auto &sg = SafeGram::Settings::Instance();

	const auto addToggle = [&](
			const QString &label,
			bool initial,
			Fn<void(bool)> onChanged) {
		const auto btn = AddButtonWithIcon(
			content,
			rpl::single(label),
			st::settingsButtonNoIcon);
		btn->toggleOn(rpl::single(initial));
		btn->toggledChanges(
		) | rpl::on_next(std::move(onChanged), btn->lifetime());
		return btn;
	};

	// --- Section 1: Ad Block & Local Archive ---
	Ui::AddSkip(content);
	Ui::AddSubsectionTitle(content, rpl::single(u"Ad Block & Local Archive"_q));

	addToggle(
		u"Hide Sponsored Ads (Client-side)"_q,
		sg.adBlock(),
		[](bool v) { SafeGram::Settings::Instance().setAdBlock(v); });

	addToggle(
		u"Local Anti-Delete (Keep Deleted Messages)"_q,
		sg.antiDelete(),
		[](bool v) { SafeGram::Settings::Instance().setAntiDelete(v); });

	addToggle(
		u"Keep Own Deleted Messages"_q,
		sg.antiDeleteOwn(),
		[](bool v) { SafeGram::Settings::Instance().setAntiDeleteOwn(v); });

	const auto opacityLabel = rpl::single(rpl::empty)
		| rpl::then(SafeGram::Settings::Instance().changes())
		| rpl::map([] {
			return SafeGram::FormatDeletedOpacityLabel(
				SafeGram::Settings::Instance().deletedOpacity());
		});
	const auto opacityBtn = AddButtonWithLabel(
		content,
		rpl::single(u"Deleted Message Opacity"_q),
		opacityLabel,
		st::settingsButtonNoIcon);
	opacityBtn->addClickHandler([=] {
		ctrl->show(Box([=](not_null<Ui::GenericBox*> box) {
			const std::vector<int> values = { 100, 85, 70, 55, 40, 25 };
			const std::vector<QString> labels = {
				u"100% (Off)"_q,
				u"85%"_q,
				u"70%"_q,
				u"55%"_q,
				u"40%"_q,
				u"25%"_q,
			};
			const auto cur = SafeGram::Settings::Instance().deletedOpacity();
			int selected = 0;
			for (int i = 0; i < int(values.size()); ++i) {
				if (values[i] == cur) {
					selected = i;
					break;
				}
			}
			SingleChoiceBox(box, {
				.title = rpl::single(u"Deleted Message Opacity"_q),
				.options = labels,
				.initialSelection = selected,
				.callback = [values](int idx) {
					if (idx >= 0 && idx < int(values.size())) {
						SafeGram::Settings::Instance().setDeletedOpacity(
							values[idx]);
						SafeGram::RefreshDeletedMessageViews();
					}
				},
			});
		}));
	});

	const auto deletedLabelSummary = rpl::single(rpl::empty)
		| rpl::then(SafeGram::Settings::Instance().changes())
		| rpl::map([] {
			return SafeGram::FormatDeletedLabelSummary(
				SafeGram::Settings::Instance().deletedLabel());
		});
	const auto deletedLabelBtn = AddButtonWithLabel(
		content,
		rpl::single(u"Deleted Message Label"_q),
		deletedLabelSummary,
		st::settingsButtonNoIcon);
	deletedLabelBtn->addClickHandler([=] {
		SafeGram::ShowDeletedLabelBox(ctrl);
	});

	addToggle(
		u"Save Local Edit History"_q,
		sg.editHistory(),
		[](bool v) { SafeGram::Settings::Instance().setEditHistory(v); });

	const auto retentionLabel = rpl::single(rpl::empty)
		| rpl::then(SafeGram::Settings::Instance().changes())
		| rpl::map([] {
			return SafeGram::FormatRetentionLabel(
				SafeGram::Settings::Instance().archiveRetentionDays());
		});
	const auto retentionBtn = AddButtonWithLabel(
		content,
		rpl::single(u"Archive Retention Period"_q),
		retentionLabel,
		st::settingsButtonNoIcon);
	retentionBtn->addClickHandler([=] {
		ctrl->show(Box([=](not_null<Ui::GenericBox*> box) {
			const std::vector<int> values = { 7, 30, 90, 0 };
			const std::vector<QString> labels = {
				u"7 days"_q,
				u"30 days"_q,
				u"90 days"_q,
				u"Forever"_q,
			};
			const auto cur = SafeGram::Settings::Instance().archiveRetentionDays();
			int selected = 1;
			for (int i = 0; i < int(values.size()); ++i) {
				if (values[i] == cur) {
					selected = i;
					break;
				}
			}
			SingleChoiceBox(box, {
				.title = rpl::single(u"Archive Retention Period"_q),
				.options = labels,
				.initialSelection = selected,
				.callback = [values](int idx) {
					if (idx >= 0 && idx < int(values.size())) {
						const auto days = values[idx];
						SafeGram::Settings::Instance().setArchiveRetentionDays(days);
						SafeGram::ArchiveStore::Instance().pruneExpired(days);
					}
				},
			});
		}));
	});

	const auto browseDeleted = AddButtonWithIcon(
		content,
		rpl::single(u"Browse Deleted Messages Archive"_q),
		st::settingsButton,
		{ &st::menuIconChatBubble });
	browseDeleted->addClickHandler([=] {
		SafeGram::ShowDeletedArchiveBox(ctrl);
	});

	const auto browseBookmarks = AddButtonWithIcon(
		content,
		rpl::single(u"Browse Local Bookmarks"_q),
		st::settingsButton,
		{ &st::menuIconShowInFolder });
	browseBookmarks->addClickHandler([=] {
		SafeGram::ShowBookmarksBox(ctrl);
	});

	const auto wipeBtn = AddButtonWithIcon(
		content,
		rpl::single(u"Wipe Encrypted Local Archive"_q),
		st::settingsButton,
		{ &st::menuIconLeaveAttention });
	wipeBtn->addClickHandler([=] {
		ctrl->show(Ui::MakeConfirmBox({
			.text = rpl::single(
				u"Permanently delete all locally saved deleted messages, edit histories, and bookmarks?"_q),
			.confirmed = [=](Fn<void()> close) {
				SafeGram::ArchiveStore::Instance().wipeAll();
				close();
				ctrl->showToast(u"Local encrypted archive wiped."_q);
			},
			.confirmText = rpl::single(u"Wipe"_q),
			.confirmStyle = &st::attentionBoxButton,
		}));
	});

	const auto statsText = rpl::single(rpl::empty)
		| rpl::then(SafeGram::ArchiveStore::Instance().changes())
		| rpl::map([] {
			return SafeGram::FormatArchiveSummary(
				SafeGram::ArchiveStore::Instance().stats());
		});
	Ui::AddSkip(content);
	Ui::AddDividerText(content, statsText);

	// --- Section 2: Privacy & Safety ---
	Ui::AddSkip(content);
	Ui::AddSubsectionTitle(content, rpl::single(u"Privacy & Safety"_q));

	addToggle(
		u"Streamer Mode (Hide Notifications & Phones)"_q,
		sg.streamerMode(),
		[](bool v) { SafeGram::Settings::Instance().setStreamerMode(v); });

	addToggle(
		u"Enable Local Mute (This Device Only)"_q,
		sg.localMuteEnabled(),
		[](bool v) { SafeGram::Settings::Instance().setLocalMuteEnabled(v); });

	const auto accountId = ctrl->session().userId().bare;
	const auto localMutesLabel = rpl::single(rpl::empty)
		| rpl::then(SafeGram::Settings::Instance().changes())
		| rpl::map([accountId] {
			const auto &s = SafeGram::Settings::Instance();
			const auto count = int(s.activeLocalMutes(accountId).size());
			if (!s.localMuteEnabled()) {
				return count
					? u"Off (%1 saved)"_q.arg(count)
					: u"Off"_q;
			}
			return count
				? u"%1 active"_q.arg(count)
				: u"None"_q;
		});
	const auto localMutesBtn = AddButtonWithLabel(
		content,
		rpl::single(u"Locally Muted Chats"_q),
		localMutesLabel,
		st::settingsButtonNoIcon);
	localMutesBtn->addClickHandler([=] {
		SafeGram::ShowLocallyMutedBox(ctrl);
	});

	addToggle(
		u"Mute All Bot Notifications"_q,
		sg.muteBots(),
		[](bool v) { SafeGram::Settings::Instance().setMuteBots(v); });

	addToggle(
		u"Hide Phone Number in Settings & Profile"_q,
		sg.hidePhoneNumber(),
		[](bool v) { SafeGram::Settings::Instance().setHidePhoneNumber(v); });

	addToggle(
		u"Confirm Before Outgoing Calls"_q,
		sg.confirmBeforeCall(),
		[](bool v) { SafeGram::Settings::Instance().setConfirmBeforeCall(v); });

	Ui::AddSkip(content);
	Ui::AddDividerText(
		content,
		rpl::single(
			u"All privacy protections are strictly local. SafeGram never alters protocol presence or sends extra network requests."_q));

	// --- Section 3: Appearance & Quality of Life ---
	Ui::AddSkip(content);
	Ui::AddSubsectionTitle(content, rpl::single(u"Appearance & QoL"_q));

	addToggle(
		u"Hide Stories Bar"_q,
		sg.hideStories(),
		[](bool v) { SafeGram::Settings::Instance().setHideStories(v); });

	addToggle(
		u"Disable Pull-to-Next Channel"_q,
		sg.disableAutoNextChannel(),
		[](bool v) {
			SafeGram::Settings::Instance().setDisableAutoNextChannel(v);
		});

	addToggle(
		u"Compact Tailless Bubbles (Material Style)"_q,
		sg.compactBubbles(),
		[](bool v) { SafeGram::Settings::Instance().setCompactBubbles(v); });

	addToggle(
		u"Show Seconds in Message Timestamps"_q,
		sg.showSecondsInTime(),
		[](bool v) { SafeGram::Settings::Instance().setShowSecondsInTime(v); });

	addToggle(
		u"Show Peer ID, DC & Approx. Reg Date"_q,
		sg.showPeerMetadata(),
		[](bool v) { SafeGram::Settings::Instance().setShowPeerMetadata(v); });

	addToggle(
		u"Hide Premium/Gift Clutter in Settings"_q,
		sg.hideClutter(),
		[](bool v) { SafeGram::Settings::Instance().setHideClutter(v); });

	addToggle(
		u"Show Recent Actions Button in Chat Header"_q,
		sg.recentActionsButton(),
		[](bool v) {
			SafeGram::Settings::Instance().setRecentActionsButton(v);
		});

	const auto accountsLabel = rpl::single(rpl::empty)
		| rpl::then(SafeGram::Settings::Instance().changes())
		| rpl::map([] {
			return QString::number(SafeGram::Settings::Instance().maxAccounts());
		});
	const auto accountsBtn = AddButtonWithLabel(
		content,
		rpl::single(u"Local Account Slot Limit"_q),
		accountsLabel,
		st::settingsButtonNoIcon);
	accountsBtn->addClickHandler([=] {
		ctrl->show(Box([=](not_null<Ui::GenericBox*> box) {
			const std::vector<int> values = { 3, 6, 10 };
			const std::vector<QString> labels = {
				u"3 accounts (stock)"_q,
				u"6 accounts"_q,
				u"10 accounts"_q,
			};
			const auto cur = SafeGram::Settings::Instance().maxAccounts();
			int selected = 2;
			for (int i = 0; i < int(values.size()); ++i) {
				if (values[i] == cur) {
					selected = i;
					break;
				}
			}
			SingleChoiceBox(box, {
				.title = rpl::single(u"Local Account Slot Limit"_q),
				.options = labels,
				.initialSelection = selected,
				.callback = [values](int idx) {
					if (idx >= 0 && idx < int(values.size())) {
						SafeGram::Settings::Instance().setMaxAccounts(values[idx]);
					}
				},
			});
		}));
	});

	Ui::AddSkip(content);
	Ui::AddDividerText(
		content,
		rpl::single(
			u"SafeGram v7.5.4 • Auto-updater & crash reporting disabled at compile time."_q));

	Ui::ResizeFitChild(this, content);
}

} // namespace

Type SafeGramId() {
	return SafeGramSection::Id();
}

} // namespace Settings
