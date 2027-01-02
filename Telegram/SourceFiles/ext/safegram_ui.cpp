/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_ui.h"

#include "core/application.h"
#include "core/file_utilities.h"
#include "data/data_forum.h"
#include "data/data_forum_topic.h"
#include "data/data_peer.h"
#include "data/data_session.h"
#include "ext/safegram_ai.h"
#include "ext/safegram_archive.h"
#include "ext/safegram_filters.h"
#include "ext/safegram_media.h"
#include "ext/safegram_metadata.h"
#include "ext/safegram_privacy.h"
#include "ext/safegram_settings.h"
#include "ext/safegram_updater.h"
#include "history/history.h"
#include "history/history_item.h"
#include "lang/lang_keys.h"
#include "main/main_account.h"
#include "main/main_domain.h"
#include "main/main_session.h"
#include "mainwindow.h"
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
#include "ui/wrap/slide_wrap.h"
#include "ui/wrap/vertical_layout.h"
#include "window/window_controller.h"
#include "window/window_session_controller.h"

#include "styles/style_layers.h"
#include "styles/style_menu_icons.h"
#include "styles/style_settings.h"

#include <QtCore/QDateTime>
#include <QtCore/QFile>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QSaveFile>
#include <QtGui/QClipboard>
#include <QtGui/QGuiApplication>

#include <algorithm>
#include <array>
#include <vector>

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

[[nodiscard]] QStringList ParseTagsInput(const QString &raw) {
	QStringList result;
	constexpr auto kMaxTags = 8;
	for (const auto &part : raw.split(',', Qt::SkipEmptyParts)) {
		auto clean = part.trimmed();
		while (clean.startsWith('#')) {
			clean.remove(0, 1);
			clean = clean.trimmed();
		}
		if (clean.isEmpty()) {
			continue;
		}
		clean = clean.left(24);
		auto duplicate = false;
		for (const auto &existing : result) {
			if (existing.compare(clean, Qt::CaseInsensitive) == 0) {
				duplicate = true;
				break;
			}
		}
		if (!duplicate) {
			result.push_back(clean);
			if (result.size() >= kMaxTags) {
				break;
			}
		}
	}
	return result;
}

[[nodiscard]] QString FormatTagsLine(const QStringList &tags) {
	if (tags.isEmpty()) {
		return QString();
	}
	QStringList formatted;
	formatted.reserve(tags.size());
	for (const auto &t : tags) {
		formatted.push_back(u"#"_q + t);
	}
	return formatted.join(u"  "_q);
}

[[nodiscard]] QStringList TokenizeForDiff(const QString &text) {
	QStringList tokens;
	QString current;
	auto inSpace = false;
	for (const auto ch : text) {
		const auto space = ch.isSpace();
		if (!current.isEmpty() && space != inSpace) {
			tokens.push_back(current);
			current.clear();
		}
		current.append(ch);
		inSpace = space;
	}
	if (!current.isEmpty()) {
		tokens.push_back(current);
	}
	return tokens;
}

[[nodiscard]] TextWithEntities BuildWordDiff(
		const QString &oldText,
		const QString &newText) {
	const auto a = TokenizeForDiff(oldText);
	const auto b = TokenizeForDiff(newText);
	const auto n = int(a.size());
	const auto m = int(b.size());

	if (n == 0 && m == 0) {
		return { u"[Empty]"_q };
	}

	const auto appendStyled = [](
			TextWithEntities &out,
			const QString &chunk,
			int op) {
		if (chunk.isEmpty()) {
			return;
		}
		if (op == 0) {
			out.append(chunk);
		} else if (op < 0) {
			out.append(Ui::Text::Colorized(
				Ui::Text::Wrapped({ chunk }, EntityType::StrikeOut),
				2));
		} else {
			out.append(Ui::Text::Colorized(
				Ui::Text::Wrapped({ chunk }, EntityType::Underline),
				1));
		}
	};

	// Guard quadratic LCS matrix for very long messages.
	if (int64(n) * int64(m) > 160000) {
		auto out = TextWithEntities();
		appendStyled(out, oldText, -1);
		if (!oldText.isEmpty() && !newText.isEmpty()) {
			out.append(u"\n"_q);
		}
		appendStyled(out, newText, 1);
		return out;
	}

	std::vector<int> dp(std::size_t(n + 1) * std::size_t(m + 1), 0);
	const auto at = [&](int i, int j) -> int & {
		return dp[std::size_t(i) * std::size_t(m + 1) + std::size_t(j)];
	};
	for (int i = n - 1; i >= 0; --i) {
		for (int j = m - 1; j >= 0; --j) {
			if (a[i] == b[j]) {
				at(i, j) = at(i + 1, j + 1) + 1;
			} else {
				at(i, j) = std::max(at(i + 1, j), at(i, j + 1));
			}
		}
	}

	TextWithEntities result;
	QString pending;
	auto pendingOp = 0;
	const auto flushPending = [&] {
		appendStyled(result, pending, pendingOp);
		pending.clear();
	};
	const auto pushOp = [&](int op, const QString &tok) {
		if (!pending.isEmpty() && op != pendingOp) {
			flushPending();
		}
		pendingOp = op;
		pending += tok;
	};

	int i = 0;
	int j = 0;
	while (i < n && j < m) {
		if (a[i] == b[j]) {
			pushOp(0, a[i]);
			++i;
			++j;
		} else if (at(i + 1, j) >= at(i, j + 1)) {
			pushOp(-1, a[i]);
			++i;
		} else {
			pushOp(1, b[j]);
			++j;
		}
	}
	while (i < n) {
		pushOp(-1, a[i++]);
	}
	while (j < m) {
		pushOp(1, b[j++]);
	}
	flushPending();
	return result;
}

void ApplyDiffColors(not_null<Ui::FlatLabel*> label) {
	const auto colors = label->lifetime().make_state<
		std::array<Ui::Text::SpecialColor, 2>>();
	(*colors)[0] = { &st::boxTextFgGood->p, &st::boxTextFgGood->p };
	(*colors)[1] = { &st::attentionButtonFg->p, &st::attentionButtonFg->p };
	label->setColors(*colors);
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

void RefreshAllChatViews() {
	for (const auto &entry : Core::App().domain().accounts()) {
		if (!entry.account || !entry.account->sessionExists()) {
			continue;
		}
		entry.account->session().data().refreshAllMessageViews();
	}
	Core::App().enumerateWindows([](not_null<Window::Controller*> window) {
		if (const auto widget = window->widget()) {
			widget->update();
			for (auto *child : widget->findChildren<QWidget*>()) {
				child->update();
			}
		}
	});
}

void SaveJsonWithWarning(
		not_null<Window::SessionController*> controller,
		const QString &warningText,
		const QString &caption,
		const QString &defaultFilename,
		Fn<QByteArray()> buildJson,
		const QString &successToast) {
	controller->show(Ui::MakeConfirmBox({
		.text = rpl::single(warningText),
		.confirmed = [=](Fn<void()> close) {
			close();
			FileDialog::GetWritePath(
				controller->widget().get(),
				caption,
				u"JSON files (*.json)"_q,
				defaultFilename,
				[=](QString &&path) {
					if (path.isEmpty()) {
						return;
					}
					QSaveFile file(path);
					if (!file.open(QIODevice::WriteOnly)) {
						controller->showToast(u"Could not write file."_q);
						return;
					}
					file.write(buildJson());
					if (!file.commit()) {
						controller->showToast(u"Failed to save file."_q);
						return;
					}
					RestrictFileToOwner(path);
					controller->showToast(successToast);
				});
		},
		.confirmText = rpl::single(u"Export JSON"_q),
	}));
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
			RefreshAllChatViews();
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
			RefreshAllChatViews();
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
	if (s.decryptFailed) {
		return u"Local archive could not be unlocked with the current local key. Use Wipe Local Archive to reset."_q;
	}
	const auto kb = (s.diskBytes + 1023) / 1024;
	return u"Local archive: %1 deleted, %2 edit logs, %3 bookmarks, %4 excluded chats (%5 KB)."_q
		.arg(s.deletedCount)
		.arg(s.editEntries)
		.arg(s.bookmarksCount)
		.arg(s.excludedPeers)
		.arg(kb);
}

void ShowEditHistoryBoxImpl(
		not_null<Window::SessionController*> controller,
		not_null<HistoryItem*> item,
		bool showDiffs) {
	const auto accountId = item->history()->session().userId().bare;
	const auto peerId = item->history()->peer->id.value;
	const auto msgId = item->id.bare;
	const auto edits = ArchiveStore::Instance().editsFor(
		accountId,
		peerId,
		msgId);
	const auto currentText = item->originalText().text;
	const auto owner = &item->history()->owner();
	const auto fullId = item->fullId();

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(showDiffs
			? u"Local Edit History (Word Diffs)"_q
			: u"Local Edit History"_q));
		const auto container = box->verticalLayout();

		if (edits.empty()) {
			container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					u"No previous versions recorded locally for this message."_q,
					st::boxLabel),
				st::boxRowPadding);
		} else if (showDiffs) {
			for (int i = 0; i < int(edits.size()); ++i) {
				const auto &prev = edits[i];
				const auto &nextText = (i + 1 < int(edits.size()))
					? edits[i + 1].text
					: currentText;
				const auto header = (i + 1 < int(edits.size()))
					? u"Edit %1 → %2  •  %3"_q
						.arg(i + 1)
						.arg(i + 2)
						.arg(FormatEpoch(prev.editedAt))
					: u"Edit %1 → Current  •  %2"_q
						.arg(i + 1)
						.arg(FormatEpoch(prev.editedAt));
				Ui::AddSubsectionTitle(container, rpl::single(header));

				const auto lbl = container->add(
					object_ptr<Ui::FlatLabel>(container, st::boxLabel),
					st::boxRowPadding);
				ApplyDiffColors(lbl);
				lbl->setSelectable(true);
				lbl->setMarkedText(BuildWordDiff(prev.text, nextText));
				Ui::AddSkip(container);
				Ui::AddDivider(container);
			}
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
			box->addButton(
				rpl::single(showDiffs ? u"Raw Versions"_q : u"Word Diffs"_q),
				[=] {
					if (const auto live = owner->message(fullId)) {
						box->closeBox();
						ShowEditHistoryBoxImpl(controller, live, !showDiffs);
					}
				});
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

} // namespace

void ShowEditHistoryBox(
		not_null<Window::SessionController*> controller,
		not_null<HistoryItem*> item) {
	ShowEditHistoryBoxImpl(
		controller,
		item,
		Settings::Instance().editHistoryDiffs());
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
				rpl::single(u"Optional private note"_q)),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto tagsField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"Optional tags (comma-separated, e.g. work, links)"_q)),
			st::boxRowPadding);
		tagsField->setMaxLength(120);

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
				.tags = ParseTagsInput(tagsField->getLastText()),
			});
			box->closeBox();
			controller->showToast(u"Saved to local bookmarks."_q);
		};
		tagsField->submits() | rpl::on_next([=] {
			save();
		}, box->lifetime());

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
			const auto searchField = container->add(
				object_ptr<Ui::InputField>(
					container,
					st::defaultInputField,
					rpl::single(u"Search bookmarks or #tag..."_q)),
				st::boxRowPadding);
			Ui::AddSkip(container);
			Ui::AddDivider(container);

			const auto listWrap = container->add(
				object_ptr<Ui::VerticalLayout>(container));

			const auto rebuild = [=](const QString &rawQuery) {
				listWrap->clear();
				auto q = rawQuery.trimmed();
				const auto tagOnly = q.startsWith('#');
				if (tagOnly) {
					q.remove(0, 1);
					q = q.trimmed();
				}

				constexpr auto kMaxDisplay = 100;
				int matched = 0;
				int shown = 0;
				for (const auto &rec : items) {
					auto matches = q.isEmpty();
					if (!matches) {
						for (const auto &tag : rec.tags) {
							if (tag.contains(q, Qt::CaseInsensitive)) {
								matches = true;
								break;
							}
						}
						if (!matches && !tagOnly) {
							matches = rec.peerTitle.contains(q, Qt::CaseInsensitive)
								|| rec.senderName.contains(q, Qt::CaseInsensitive)
								|| rec.snippet.contains(q, Qt::CaseInsensitive)
								|| rec.note.contains(q, Qt::CaseInsensitive);
						}
					}
					if (!matches) {
						continue;
					}
					++matched;
					if (shown >= kMaxDisplay) {
						continue;
					}
					++shown;

					const auto header = u"%1  •  %2"_q
						.arg(rec.peerTitle.isEmpty()
							? FormatPeerId(PeerId(rec.peerId))
							: rec.peerTitle)
						.arg(FormatEpoch(rec.date));
					Ui::AddSubsectionTitle(listWrap, rpl::single(header));

					QString body = rec.senderName + u": "_q + rec.snippet;
					if (!rec.note.isEmpty()) {
						body += u"\nNote: "_q + rec.note;
					}
					const auto tagsLine = FormatTagsLine(rec.tags);
					if (!tagsLine.isEmpty()) {
						body += u"\nTags: "_q + tagsLine;
					}
					const auto lbl = listWrap->add(
						object_ptr<Ui::FlatLabel>(listWrap, body, st::boxLabel),
						st::boxRowPadding);
					lbl->setSelectable(true);

					const auto jump = ::Settings::AddButtonWithIcon(
						listWrap,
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
						listWrap,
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

					Ui::AddDivider(listWrap);
				}
				if (matched == 0) {
					Ui::AddSkip(listWrap);
					listWrap->add(
						object_ptr<Ui::FlatLabel>(
							listWrap,
							u"No bookmarks match your filter."_q,
							st::boxLabel),
						st::boxRowPadding);
				} else if (matched > kMaxDisplay) {
					Ui::AddDividerText(
						listWrap,
						rpl::single(u"Showing latest %1 of %2 matching bookmarks."_q
							.arg(kMaxDisplay)
							.arg(matched)));
				}
			};

			rebuild(QString());
			searchField->changes() | rpl::on_next([=] {
				rebuild(searchField->getLastText());
			}, box->lifetime());

			box->addLeftButton(rpl::single(u"Export JSON"_q), [=] {
				SaveJsonWithWarning(
					controller,
					u"Exported JSON is saved as unencrypted plaintext on disk. Continue?"_q,
					u"Export SafeGram Bookmarks"_q,
					u"safegram-bookmarks.json"_q,
					[items] {
						QJsonArray arr;
						for (const auto &rec : items) {
							QJsonObject o;
							o.insert(u"peerId"_q, QString::number(rec.peerId));
							o.insert(u"msgId"_q, QString::number(rec.msgId));
							o.insert(u"peerTitle"_q, rec.peerTitle);
							o.insert(u"senderName"_q, rec.senderName);
							o.insert(u"date"_q, FormatEpoch(rec.date));
							o.insert(u"snippet"_q, rec.snippet);
							o.insert(u"note"_q, rec.note);
							QJsonArray tg;
							for (const auto &t : rec.tags) {
								tg.append(t);
							}
							o.insert(u"tags"_q, tg);
							arr.append(o);
						}
						return QJsonDocument(arr).toJson(QJsonDocument::Indented);
					},
					u"Bookmarks exported to JSON."_q);
			});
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
			const auto searchField = container->add(
				object_ptr<Ui::InputField>(
					container,
					st::defaultInputField,
					rpl::single(u"Search deleted messages, sender, or chat..."_q)),
				st::boxRowPadding);
			Ui::AddSkip(container);
			Ui::AddDivider(container);

			const auto listWrap = container->add(
				object_ptr<Ui::VerticalLayout>(container));

			const auto rebuild = [=](const QString &rawQuery) {
				listWrap->clear();
				const auto q = rawQuery.trimmed();
				constexpr auto kMaxDisplay = 100;
				int matched = 0;
				int shown = 0;

				for (const auto &rec : items) {
					const auto matches = q.isEmpty()
						|| rec.peerTitle.contains(q, Qt::CaseInsensitive)
						|| rec.senderName.contains(q, Qt::CaseInsensitive)
						|| rec.text.contains(q, Qt::CaseInsensitive);
					if (!matches) {
						continue;
					}
					++matched;
					if (shown >= kMaxDisplay) {
						continue;
					}
					++shown;

					const auto title = u"%1  •  Deleted %2"_q
						.arg(rec.peerTitle.isEmpty()
							? FormatPeerId(PeerId(rec.peerId))
							: rec.peerTitle)
						.arg(FormatEpoch(rec.deletedAt));
					Ui::AddSubsectionTitle(listWrap, rpl::single(title));

					const auto body = u"%1 (%2):\n%3"_q
						.arg(rec.senderName)
						.arg(FormatEpoch(rec.date))
						.arg(rec.text.isEmpty()
							? u"[Media / Non-text message]"_q
							: rec.text);
					const auto lbl = listWrap->add(
						object_ptr<Ui::FlatLabel>(listWrap, body, st::boxLabel),
						st::boxRowPadding);
					lbl->setSelectable(true);
					Ui::AddSkip(listWrap);
					Ui::AddDivider(listWrap);
				}

				if (matched == 0) {
					Ui::AddSkip(listWrap);
					listWrap->add(
						object_ptr<Ui::FlatLabel>(
							listWrap,
							u"No deleted messages match your search."_q,
							st::boxLabel),
						st::boxRowPadding);
				} else if (matched > kMaxDisplay) {
					Ui::AddDividerText(
						listWrap,
						rpl::single(u"Showing latest %1 of %2 matching records."_q
							.arg(kMaxDisplay)
							.arg(matched)));
				}
			};

			rebuild(QString());
			searchField->changes() | rpl::on_next([=] {
				rebuild(searchField->getLastText());
			}, box->lifetime());

			box->addLeftButton(rpl::single(u"Export JSON"_q), [=] {
				SaveJsonWithWarning(
					controller,
					u"Exported JSON is saved as unencrypted plaintext on disk. Continue?"_q,
					u"Export Deleted Messages Archive"_q,
					u"safegram-deleted-archive.json"_q,
					[items] {
						QJsonArray arr;
						for (const auto &rec : items) {
							QJsonObject o;
							o.insert(u"peerId"_q, QString::number(rec.peerId));
							o.insert(u"msgId"_q, QString::number(rec.msgId));
							o.insert(u"peerTitle"_q, rec.peerTitle);
							o.insert(u"senderName"_q, rec.senderName);
							o.insert(u"date"_q, FormatEpoch(rec.date));
							o.insert(u"deletedAt"_q, FormatEpoch(rec.deletedAt));
							o.insert(u"text"_q, rec.text);
							arr.append(o);
						}
						return QJsonDocument(arr).toJson(QJsonDocument::Indented);
					},
					u"Deleted messages exported to JSON."_q);
			});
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

	struct FilterRow {
		not_null<Ui::SlideWrap<Ui::VerticalLayout>*> wrap;
		QString keywords;
		bool isHeader = false;
	};
	const auto rows = content->lifetime().make_state<std::vector<FilterRow>>();

	Ui::AddSkip(content);
	const auto searchField = content->add(
		object_ptr<Ui::InputField>(
			content,
			st::defaultInputField,
			rpl::single(u"Search SafeGram settings..."_q)),
		st::boxRowPadding);
	Ui::AddSkip(content);

	const auto addHeader = [&](const QString &title) {
		const auto wrap = content->add(
			object_ptr<Ui::SlideWrap<Ui::VerticalLayout>>(
				content,
				object_ptr<Ui::VerticalLayout>(content)));
		Ui::AddSkip(wrap->entity());
		Ui::AddSubsectionTitle(wrap->entity(), rpl::single(title));
		rows->push_back({ wrap, title.toLower(), true });
	};

	const auto addDividerBlock = [&](Fn<void(not_null<Ui::VerticalLayout*>)> build) {
		const auto wrap = content->add(
			object_ptr<Ui::SlideWrap<Ui::VerticalLayout>>(
				content,
				object_ptr<Ui::VerticalLayout>(content)));
		build(wrap->entity());
		rows->push_back({ wrap, QString(), true });
	};

	const auto addFilterable = [&](
			const QString &keywords,
			Fn<void(not_null<Ui::VerticalLayout*>)> build) {
		const auto wrap = content->add(
			object_ptr<Ui::SlideWrap<Ui::VerticalLayout>>(
				content,
				object_ptr<Ui::VerticalLayout>(content)));
		build(wrap->entity());
		rows->push_back({ wrap, keywords.toLower(), false });
	};

	const auto addToggle = [&](
			const QString &label,
			const QString &extraKeywords,
			bool initial,
			Fn<void(bool)> onChanged) {
		addFilterable(label + ' ' + extraKeywords, [&](not_null<Ui::VerticalLayout*> box) {
			const auto btn = AddButtonWithIcon(
				box,
				rpl::single(label),
				st::settingsButtonNoIcon);
			btn->toggleOn(rpl::single(initial));
			btn->toggledChanges(
			) | rpl::on_next(std::move(onChanged), btn->lifetime());
		});
	};

	// --- Section 1: Ad Block & Local Archive ---
	addHeader(u"Ad Block & Local Archive"_q);

	addToggle(
		u"Hide Sponsored Ads (Client-side)"_q,
		u"adblock ads sponsored"_q,
		sg.adBlock(),
		[](bool v) { SafeGram::Settings::Instance().setAdBlock(v); });

	addToggle(
		u"Local Anti-Delete (Keep Deleted Messages)"_q,
		u"antidelete deleted archive"_q,
		sg.antiDelete(),
		[](bool v) { SafeGram::Settings::Instance().setAntiDelete(v); });

	addToggle(
		u"Keep Own Deleted Messages"_q,
		u"antidelete own deleted"_q,
		sg.antiDeleteOwn(),
		[](bool v) { SafeGram::Settings::Instance().setAntiDeleteOwn(v); });

	addFilterable(u"Deleted Message Opacity fade translucent"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto opacityLabel = rpl::single(rpl::empty)
			| rpl::then(SafeGram::Settings::Instance().changes())
			| rpl::map([] {
				return SafeGram::FormatDeletedOpacityLabel(
					SafeGram::Settings::Instance().deletedOpacity());
			});
		const auto opacityBtn = AddButtonWithLabel(
			box,
			rpl::single(u"Deleted Message Opacity"_q),
			opacityLabel,
			st::settingsButtonNoIcon);
		opacityBtn->addClickHandler([=] {
			ctrl->show(Box([=](not_null<Ui::GenericBox*> b) {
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
				SingleChoiceBox(b, {
					.title = rpl::single(u"Deleted Message Opacity"_q),
					.options = labels,
					.initialSelection = selected,
					.callback = [values](int idx) {
						if (idx >= 0 && idx < int(values.size())) {
							SafeGram::Settings::Instance().setDeletedOpacity(
								values[idx]);
							SafeGram::RefreshDeletedMessageViews();
							SafeGram::RefreshAllChatViews();
						}
					},
				});
			}));
		});
	});

	addFilterable(u"Deleted Message Label prefix badge"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto deletedLabelSummary = rpl::single(rpl::empty)
			| rpl::then(SafeGram::Settings::Instance().changes())
			| rpl::map([] {
				return SafeGram::FormatDeletedLabelSummary(
					SafeGram::Settings::Instance().deletedLabel());
			});
		const auto deletedLabelBtn = AddButtonWithLabel(
			box,
			rpl::single(u"Deleted Message Label"_q),
			deletedLabelSummary,
			st::settingsButtonNoIcon);
		deletedLabelBtn->addClickHandler([=] {
			SafeGram::ShowDeletedLabelBox(ctrl);
		});
	});

	addToggle(
		u"Save Local Edit History"_q,
		u"edits history archive"_q,
		sg.editHistory(),
		[](bool v) { SafeGram::Settings::Instance().setEditHistory(v); });

	addToggle(
		u"Show Word-Level Edit Diffs"_q,
		u"edits diff red green compare"_q,
		sg.editHistoryDiffs(),
		[](bool v) { SafeGram::Settings::Instance().setEditHistoryDiffs(v); });

	addFilterable(u"Archive Retention Period days prune"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto retentionLabel = rpl::single(rpl::empty)
			| rpl::then(SafeGram::Settings::Instance().changes())
			| rpl::map([] {
				return SafeGram::FormatRetentionLabel(
					SafeGram::Settings::Instance().archiveRetentionDays());
			});
		const auto retentionBtn = AddButtonWithLabel(
			box,
			rpl::single(u"Archive Retention Period"_q),
			retentionLabel,
			st::settingsButtonNoIcon);
		retentionBtn->addClickHandler([=] {
			ctrl->show(Box([=](not_null<Ui::GenericBox*> b) {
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
				SingleChoiceBox(b, {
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
	});

	addFilterable(u"Browse Deleted Messages Archive search export"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto browseDeleted = AddButtonWithIcon(
			box,
			rpl::single(u"Browse Deleted Messages Archive"_q),
			st::settingsButton,
			{ &st::menuIconChatBubble });
		browseDeleted->addClickHandler([=] {
			SafeGram::ShowDeletedArchiveBox(ctrl);
		});
	});

	addFilterable(u"Browse Local Bookmarks tags search export"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto browseBookmarks = AddButtonWithIcon(
			box,
			rpl::single(u"Browse Local Bookmarks"_q),
			st::settingsButton,
			{ &st::menuIconShowInFolder });
		browseBookmarks->addClickHandler([=] {
			SafeGram::ShowBookmarksBox(ctrl);
		});
	});

	addFilterable(u"Wipe Local Archive reset clear"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto wipeBtn = AddButtonWithIcon(
			box,
			rpl::single(u"Wipe Local Archive"_q),
			st::settingsButton,
			{ &st::menuIconLeaveAttention });
		wipeBtn->addClickHandler([=] {
			ctrl->show(Ui::MakeConfirmBox({
				.text = rpl::single(
					u"Permanently delete all locally saved deleted messages, edit histories, and bookmarks?"_q),
				.confirmed = [=](Fn<void()> close) {
					SafeGram::ArchiveStore::Instance().wipeAll();
					close();
					ctrl->showToast(u"Local archive wiped."_q);
				},
				.confirmText = rpl::single(u"Wipe"_q),
				.confirmStyle = &st::attentionBoxButton,
			}));
		});
	});

	addDividerBlock([](not_null<Ui::VerticalLayout*> box) {
		const auto statsText = rpl::single(rpl::empty)
			| rpl::then(SafeGram::ArchiveStore::Instance().changes())
			| rpl::map([] {
				return SafeGram::FormatArchiveSummary(
					SafeGram::ArchiveStore::Instance().stats());
			});
		Ui::AddSkip(box);
		Ui::AddDividerText(box, statsText);
	});

	// --- Section 2: Privacy & Safety ---
	addHeader(u"Privacy & Safety"_q);

	addToggle(
		u"Streamer Mode (Hide Notifications, Phones & Session IPs)"_q,
		u"streamer obs privacy ip redact"_q,
		sg.streamerMode(),
		[](bool v) {
			SafeGram::Settings::Instance().setStreamerMode(v);
			SafeGram::RefreshAllChatViews();
		});

	addToggle(
		u"Block Screen Capture in Streamer Mode"_q,
		u"streamer capture screenshot obs affinity"_q,
		sg.streamerCaptureBlock(),
		[](bool v) { SafeGram::Settings::Instance().setStreamerCaptureBlock(v); });

	addToggle(
		u"Hide Chat Previews in Streamer Mode"_q,
		u"streamer chat list preview snippet"_q,
		sg.streamerHidePreviews(),
		[](bool v) {
			SafeGram::Settings::Instance().setStreamerHidePreviews(v);
			SafeGram::RefreshAllChatViews();
		});

	addToggle(
		u"Enable Local Mute (This Device Only)"_q,
		u"mute notifications local"_q,
		sg.localMuteEnabled(),
		[](bool v) { SafeGram::Settings::Instance().setLocalMuteEnabled(v); });

	const auto accountId = ctrl->session().userId().bare;
	addFilterable(u"Locally Muted Chats manage unmute"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto localMutesLabel = rpl::single(rpl::empty)
			| rpl::then(rpl::merge(
				SafeGram::Settings::Instance().changes(),
				SafeGram::ArchiveStore::Instance().changes()))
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
			box,
			rpl::single(u"Locally Muted Chats"_q),
			localMutesLabel,
			st::settingsButtonNoIcon);
		localMutesBtn->addClickHandler([=] {
			SafeGram::ShowLocallyMutedBox(ctrl);
		});
	});

	addToggle(
		u"Mute All Bot Notifications"_q,
		u"bots mute silence"_q,
		sg.muteBots(),
		[](bool v) { SafeGram::Settings::Instance().setMuteBots(v); });

	addToggle(
		u"Hide Phone Number in Settings & Profile"_q,
		u"phone spoiler privacy"_q,
		sg.hidePhoneNumber(),
		[](bool v) { SafeGram::Settings::Instance().setHidePhoneNumber(v); });

	addToggle(
		u"Confirm Before Outgoing Calls"_q,
		u"calls confirm voice video"_q,
		sg.confirmBeforeCall(),
		[](bool v) { SafeGram::Settings::Instance().setConfirmBeforeCall(v); });

	addToggle(
		u"Minimal Diagnostic Logging (log.txt)"_q,
		u"logs fingerprint bluetooth gpu hardware"_q,
		sg.minimalLogging(),
		[](bool v) { SafeGram::Settings::Instance().setMinimalLogging(v); });

	addToggle(
		u"Strip URL Tracking Parameters"_q,
		u"utm fbclid gclid url tracker privacy link"_q,
		sg.stripUrlTrackers(),
		[](bool v) { SafeGram::Settings::Instance().setStripUrlTrackers(v); });

	addToggle(
		u"Phishing & Homograph Link Warning"_q,
		u"phishing punycode homograph link spoof warning"_q,
		sg.phishingLinkWarning(),
		[](bool v) { SafeGram::Settings::Instance().setPhishingLinkWarning(v); });

	addToggle(
		u"Warn Before Pasting Secrets / API Keys"_q,
		u"paste secret api key token private key warning"_q,
		sg.pasteSecretWarning(),
		[](bool v) { SafeGram::Settings::Instance().setPasteSecretWarning(v); });

	addToggle(
		u"Strip Photo EXIF / Metadata on Upload"_q,
		u"exif gps metadata strip upload photo"_q,
		sg.stripUploadMetadata(),
		[](bool v) { SafeGram::Settings::Instance().setStripUploadMetadata(v); });

	addToggle(
		u"Anonymize Uploaded Filenames"_q,
		u"filename anonymous photo video upload privacy"_q,
		sg.anonymousFilenames(),
		[](bool v) { SafeGram::Settings::Instance().setAnonymousFilenames(v); });

	addToggle(
		u"Force Relay Calls (Disable P2P IP Exposure)"_q,
		u"calls relay p2p ip hide voip"_q,
		sg.forceRelayCalls(),
		[](bool v) { SafeGram::Settings::Instance().setForceRelayCalls(v); });

	addToggle(
		u"Confirm Before Sending Stickers, GIFs & Voice"_q,
		u"confirm send sticker gif voice media"_q,
		sg.confirmBeforeSendMedia(),
		[](bool v) {
			SafeGram::Settings::Instance().setConfirmBeforeSendMedia(v);
		});

	addToggle(
		u"Hidden Chats PIN Vault"_q,
		u"hidden chats vault pin lock duress"_q,
		sg.hiddenChatsVaultEnabled(),
		[](bool v) {
			SafeGram::Settings::Instance().setHiddenChatsVaultEnabled(v);
			SafeGram::RefreshVaultDialogVisibility();
		});

	addFilterable(u"Manage Hidden Chats Vault & Duress PIN"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto vaultBtn = AddButtonWithIcon(
			box,
			rpl::single(u"Manage Hidden Chats Vault & Duress PIN"_q),
			st::settingsButton,
			{ &st::menuIconLock });
		vaultBtn->addClickHandler([=] {
			SafeGram::ShowVaultManagerBox(ctrl);
		});
	});

	addFilterable(u"Privacy Checkup Dashboard audit"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto checkupBtn = AddButtonWithIcon(
			box,
			rpl::single(u"Run Privacy Checkup"_q),
			st::settingsButtonNoIcon);
		checkupBtn->addClickHandler([=] {
			SafeGram::ShowPrivacyCheckupBox(ctrl);
		});
	});

	addFilterable(u"Kaboom Local Wipe emergency logout"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto kaboomBtn = AddButtonWithIcon(
			box,
			rpl::single(u"Kaboom Wipe (Clear SafeGram Data & Log Out)"_q),
			st::settingsButton,
			{ &st::menuIconLeaveAttention });
		kaboomBtn->addClickHandler([=] {
			ctrl->show(Ui::MakeConfirmBox({
				.text = rpl::single(
					u"Immediately wipe all SafeGram local archive/settings and log out active sessions?"_q),
				.confirmed = [=](Fn<void()> close) {
					close();
					SafeGram::TriggerKaboomWipe(ctrl);
				},
				.confirmText = rpl::single(u"Wipe & Log Out"_q),
				.confirmStyle = &st::attentionBoxButton,
			}));
		});
	});

	addDividerBlock([](not_null<Ui::VerticalLayout*> box) {
		Ui::AddSkip(box);
		Ui::AddDivider(box);
	});

	// --- Section 3: Filters, Chat & Forward Pro ---
	addHeader(u"Filters, Chat & Forward Pro"_q);

	addToggle(
		u"Regex Message Filters & Promo-Footer Cleaner"_q,
		u"regex filter spam promo footer clean"_q,
		sg.regexFiltersEnabled(),
		[](bool v) { SafeGram::Settings::Instance().setRegexFiltersEnabled(v); });

	addFilterable(u"Manage Regex Filter Rules tester"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto btn = AddButtonWithIcon(
			box,
			rpl::single(u"Manage Regex Filter Rules"_q),
			st::settingsButtonNoIcon);
		btn->addClickHandler([=] {
			SafeGram::ShowRegexFiltersBox(ctrl);
		});
	});

	addToggle(
		u"Filter Zalgo / Diacritic Spam Text"_q,
		u"zalgo unicode spam filter"_q,
		sg.zalgoFilter(),
		[](bool v) { SafeGram::Settings::Instance().setZalgoFilter(v); });

	addToggle(
		u"Hide Messages from Blocked Users in Groups"_q,
		u"blocked users hide groups spam"_q,
		sg.hideBlockedInGroups(),
		[](bool v) { SafeGram::Settings::Instance().setHideBlockedInGroups(v); });

	addToggle(
		u"Auto-Mute Newly Joined Channels & Groups"_q,
		u"auto mute join channel group"_q,
		sg.autoMuteOnJoin(),
		[](bool v) { SafeGram::Settings::Instance().setAutoMuteOnJoin(v); });

	addToggle(
		u"Forward Pro (No-Quote & Quick Forward to Saved)"_q,
		u"forward quote saved messages quick"_q,
		sg.forwardProEnabled(),
		[](bool v) { SafeGram::Settings::Instance().setForwardProEnabled(v); });

	addToggle(
		u"Delete for Everyone Checked by Default"_q,
		u"delete revoke everyone default"_q,
		sg.deleteForEveryoneDefault(),
		[](bool v) {
			SafeGram::Settings::Instance().setDeleteForEveryoneDefault(v);
		});

	addToggle(
		u"Auto-Schedule Messages When Slow-Mode Active"_q,
		u"slowmode schedule auto send"_q,
		sg.autoScheduleSlowMode(),
		[](bool v) { SafeGram::Settings::Instance().setAutoScheduleSlowMode(v); });

	addToggle(
		u"Local Chat Aliases & Private Contact Notes"_q,
		u"alias nickname notes contact local"_q,
		sg.localChatAliases(),
		[](bool v) { SafeGram::Settings::Instance().setLocalChatAliases(v); });

	addToggle(
		u"Unlimited Local Pins"_q,
		u"pins local unlimited chats"_q,
		sg.localPinsEnabled(),
		[](bool v) { SafeGram::Settings::Instance().setLocalPinsEnabled(v); });

	addFilterable(u"Browse Unlimited Local Pins"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto pinsBtn = AddButtonWithIcon(
			box,
			rpl::single(u"Browse Local Pins"_q),
			st::settingsButton,
			{ &st::menuIconPin });
		pinsBtn->addClickHandler([=] {
			SafeGram::ShowLocalPinsBox(ctrl);
		});
	});

	addToggle(
		u"Admin Power Tools (Quick Admins List)"_q,
		u"admin tools group channel moderators"_q,
		sg.adminPowerTools(),
		[](bool v) { SafeGram::Settings::Instance().setAdminPowerTools(v); });

	addToggle(
		u"Developer Tools (Copy Inline Bot Callback Data)"_q,
		u"developer bot callback json inline"_q,
		sg.developerPowerTools(),
		[](bool v) { SafeGram::Settings::Instance().setDeveloperPowerTools(v); });

	addDividerBlock([](not_null<Ui::VerticalLayout*> box) {
		Ui::AddSkip(box);
		Ui::AddDivider(box);
	});

	// --- Section 4: Appearance, Media & Network ---
	addHeader(u"Appearance, Media & Network"_q);

	addToggle(
		u"Wide Message Bubbles"_q,
		u"wide bubbles width chat layout"_q,
		sg.wideBubbles(),
		[](bool v) {
			SafeGram::Settings::Instance().setWideBubbles(v);
			SafeGram::RefreshAllChatViews();
		});

	addFilterable(u"Windows 11 Backdrop Mica Acrylic Glass"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto backdropLabel = rpl::single(rpl::empty)
			| rpl::then(SafeGram::Settings::Instance().changes())
			| rpl::map([] {
				const auto m = SafeGram::Settings::Instance().winBackdropMode();
				return (m == 1) ? u"Mica"_q : (m == 2) ? u"Acrylic"_q : u"Off"_q;
			});
		const auto btn = AddButtonWithLabel(
			box,
			rpl::single(u"Windows 11 Window Backdrop"_q),
			backdropLabel,
			st::settingsButtonNoIcon);
		btn->addClickHandler([=] {
			ctrl->show(Box([=](not_null<Ui::GenericBox*> b) {
				SingleChoiceBox(b, {
					.title = rpl::single(u"Windows 11 Backdrop"_q),
					.options = { u"Off"_q, u"Mica"_q, u"Acrylic"_q },
					.initialSelection = SafeGram::Settings::Instance().winBackdropMode(),
					.callback = [](int idx) {
						SafeGram::Settings::Instance().setWinBackdropMode(idx);
						SafeGram::RefreshAllWindowBackdrops();
					},
				});
			}));
		});
	});

	addToggle(
		u"Send Photos Uncompressed by Default"_q,
		u"photos uncompressed document raw quality"_q,
		sg.sendPhotosUncompressed(),
		[](bool v) {
			SafeGram::Settings::Instance().setSendPhotosUncompressed(v);
		});

	addToggle(
		u"High-Quality Photo Compression (96% JPEG)"_q,
		u"jpeg quality 96 photo compression"_q,
		sg.highQualityPhotos(),
		[](bool v) { SafeGram::Settings::Instance().setHighQualityPhotos(v); });

	addToggle(
		u"Message Shot Privacy Cards"_q,
		u"message shot screenshot card anonymous"_q,
		sg.messageShotEnabled(),
		[](bool v) { SafeGram::Settings::Instance().setMessageShotEnabled(v); });

	addFilterable(u"External Video Player MPV VLC path"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto playerLabel = rpl::single(rpl::empty)
			| rpl::then(SafeGram::Settings::Instance().changes())
			| rpl::map([] {
				const auto p = SafeGram::Settings::Instance().externalVideoPlayer();
				return p.isEmpty() ? u"Off"_q : p;
			});
		const auto btn = AddButtonWithLabel(
			box,
			rpl::single(u"External Video Player (MPV / VLC)"_q),
			playerLabel,
			st::settingsButtonNoIcon);
		btn->addClickHandler([=] {
			ctrl->show(Box([=](not_null<Ui::GenericBox*> b) {
				b->setTitle(rpl::single(u"External Video Player"_q));
				const auto c = b->verticalLayout();
				const auto field = c->add(
					object_ptr<Ui::InputField>(
						c,
						st::defaultInputField,
						rpl::single(u"Path to mpv.exe or vlc.exe (empty = Off)"_q),
						SafeGram::Settings::Instance().externalVideoPlayer()),
					st::boxRowPadding);
				b->addButton(tr::lng_settings_save(), [=] {
					SafeGram::Settings::Instance().setExternalVideoPlayer(
						field->getLastText());
					b->closeBox();
				});
				b->addButton(tr::lng_cancel(), [=] { b->closeBox(); });
				b->addLeftButton(rpl::single(u"Clear"_q), [=] {
					SafeGram::Settings::Instance().setExternalVideoPlayer(QString());
					b->closeBox();
				});
			}));
		});
	});

	addFilterable(u"Telegram DC1 DC5 Latency Diagnostics ping network"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto dcBtn = AddButtonWithIcon(
			box,
			rpl::single(u"DC1–DC5 Latency Diagnostics"_q),
			st::settingsButtonNoIcon);
		dcBtn->addClickHandler([=] {
			SafeGram::ShowDcDiagnosticsBox(ctrl);
		});
	});

	addDividerBlock([](not_null<Ui::VerticalLayout*> box) {
		Ui::AddSkip(box);
		Ui::AddDivider(box);
	});

	// --- Section 5: AI, Translation & Whisper (BYOK) ---
	addHeader(u"AI, Translation & Whisper (BYOK)"_q);

	addToggle(
		u"Multi-Engine Message Translator"_q,
		u"translate google lingva deeplx byok"_q,
		sg.customTranslatorEnabled(),
		[](bool v) {
			SafeGram::Settings::Instance().setCustomTranslatorEnabled(v);
		});

	addToggle(
		u"BYOK / Local Whisper Voice Transcription"_q,
		u"whisper transcribe voice audio speech byok"_q,
		sg.byokTranscriptionEnabled(),
		[](bool v) {
			SafeGram::Settings::Instance().setByokTranscriptionEnabled(v);
		});

	addToggle(
		u"BYOK AI Chat Summarizer (Opt-In Confirm)"_q,
		u"ai summarize chat unread byok ollama openai"_q,
		sg.byokSummarizerEnabled(),
		[](bool v) {
			SafeGram::Settings::Instance().setByokSummarizerEnabled(v);
		});

	addFilterable(u"Configure Translator, Whisper & BYOK AI Keys"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto aiBtn = AddButtonWithIcon(
			box,
			rpl::single(u"Configure Translator, Whisper & BYOK AI"_q),
			st::settingsButtonNoIcon);
		aiBtn->addClickHandler([=] {
			SafeGram::ShowByokConfigBox(ctrl);
		});
	});

	addDividerBlock([](not_null<Ui::VerticalLayout*> box) {
		Ui::AddSkip(box);
		Ui::AddDivider(box);
	});

	// --- Section 3: Appearance & Quality of Life ---
	addHeader(u"Appearance & QoL"_q);

	addToggle(
		u"Hide Stories Bar"_q,
		u"stories hide strip"_q,
		sg.hideStories(),
		[](bool v) { SafeGram::Settings::Instance().setHideStories(v); });

	addToggle(
		u"Disable Pull-to-Next Channel"_q,
		u"channel next pull scroll"_q,
		sg.disableAutoNextChannel(),
		[](bool v) {
			SafeGram::Settings::Instance().setDisableAutoNextChannel(v);
		});

	addToggle(
		u"Compact Tailless Bubbles (Material Style)"_q,
		u"bubbles compact tail material"_q,
		sg.compactBubbles(),
		[](bool v) {
			SafeGram::Settings::Instance().setCompactBubbles(v);
			SafeGram::RefreshAllChatViews();
		});

	addToggle(
		u"Show Seconds in Message Timestamps"_q,
		u"time seconds clock timestamp"_q,
		sg.showSecondsInTime(),
		[](bool v) {
			SafeGram::Settings::Instance().setShowSecondsInTime(v);
			SafeGram::RefreshAllChatViews();
		});

	addToggle(
		u"Show Peer ID, DC & Approx. Reg Date"_q,
		u"peer id dc registration metadata"_q,
		sg.showPeerMetadata(),
		[](bool v) { SafeGram::Settings::Instance().setShowPeerMetadata(v); });

	addToggle(
		u"Hide Premium/Gift Clutter in Settings"_q,
		u"clutter premium stars gifts business"_q,
		sg.hideClutter(),
		[](bool v) { SafeGram::Settings::Instance().setHideClutter(v); });

	addToggle(
		u"Show Recent Actions Button in Chat Header"_q,
		u"admin recent actions log header"_q,
		sg.recentActionsButton(),
		[](bool v) {
			SafeGram::Settings::Instance().setRecentActionsButton(v);
		});

	addFilterable(u"Local Account Slot Limit multi account"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto accountsLabel = rpl::single(rpl::empty)
			| rpl::then(SafeGram::Settings::Instance().changes())
			| rpl::map([] {
				return QString::number(SafeGram::Settings::Instance().maxAccounts());
			});
		const auto accountsBtn = AddButtonWithLabel(
			box,
			rpl::single(u"Local Account Slot Limit"_q),
			accountsLabel,
			st::settingsButtonNoIcon);
		accountsBtn->addClickHandler([=] {
			ctrl->show(Box([=](not_null<Ui::GenericBox*> b) {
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
				SingleChoiceBox(b, {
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
	});

	addDividerBlock([](not_null<Ui::VerticalLayout*> box) {
		Ui::AddSkip(box);
		Ui::AddDivider(box);
	});

	// --- Section 4: Updates & Backup ---
	addHeader(u"Updates & Backup"_q);

	addToggle(
		u"Check SafeGram GitHub Releases on Startup"_q,
		u"update github release check startup"_q,
		sg.checkSafeGramUpdates(),
		[](bool v) { SafeGram::Settings::Instance().setCheckSafeGramUpdates(v); });

	addFilterable(u"Check for SafeGram Updates Now github release"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto checkBtn = AddButtonWithIcon(
			box,
			rpl::single(u"Check for SafeGram Updates Now"_q),
			st::settingsButtonNoIcon);
		checkBtn->addClickHandler([=] {
			SafeGram::CheckForUpdates(ctrl, false);
		});
	});

	addFilterable(u"Export SafeGram Settings JSON backup config"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto exportBtn = AddButtonWithIcon(
			box,
			rpl::single(u"Export SafeGram Settings (JSON)"_q),
			st::settingsButtonNoIcon);
		exportBtn->addClickHandler([=] {
			FileDialog::GetWritePath(
				ctrl->widget().get(),
				u"Export SafeGram Settings"_q,
				u"JSON files (*.json)"_q,
				u"safegram-settings.json"_q,
				[=](QString &&path) {
					if (path.isEmpty()) {
						return;
					}
					QSaveFile file(path);
					if (!file.open(QIODevice::WriteOnly)) {
						ctrl->showToast(u"Could not write settings file."_q);
						return;
					}
					file.write(SafeGram::Settings::Instance().exportToJson());
					if (!file.commit()) {
						ctrl->showToast(u"Failed to export settings."_q);
						return;
					}
					SafeGram::RestrictFileToOwner(path);
					ctrl->showToast(u"SafeGram settings exported."_q);
				});
		});
	});

	addFilterable(u"Import SafeGram Settings JSON restore config"_q, [&](not_null<Ui::VerticalLayout*> box) {
		const auto importBtn = AddButtonWithIcon(
			box,
			rpl::single(u"Import SafeGram Settings (JSON)"_q),
			st::settingsButtonNoIcon);
		importBtn->addClickHandler([=] {
			FileDialog::GetOpenPath(
				ctrl->widget().get(),
				u"Import SafeGram Settings"_q,
				u"JSON files (*.json)"_q,
				[=](FileDialog::OpenResult &&result) {
					if (result.paths.isEmpty()) {
						return;
					}
					QFile file(result.paths.front());
					if (!file.open(QIODevice::ReadOnly)) {
						ctrl->showToast(u"Could not read settings file."_q);
						return;
					}
					if (!SafeGram::Settings::Instance().importFromJson(
							file.readAll())) {
						ctrl->showToast(u"Invalid SafeGram settings JSON."_q);
						return;
					}
					SafeGram::RefreshAllChatViews();
					ctrl->showToast(
						u"Settings imported. Reopen this page to refresh switches."_q);
				});
		});
	});

	searchField->changes() | rpl::on_next([=] {
		const auto q = searchField->getLastText().trimmed().toLower();
		const auto filtering = !q.isEmpty();
		for (const auto &row : *rows) {
			const auto show = filtering
				? (!row.isHeader && row.keywords.contains(q))
				: true;
			row.wrap->toggle(show, anim::type::instant);
		}
	}, content->lifetime());

	Ui::AddSkip(content);

	Ui::ResizeFitChild(this, content);
}

} // namespace

Type SafeGramId() {
	return SafeGramSection::Id();
}

} // namespace Settings
