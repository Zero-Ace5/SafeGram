/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_filters.h"

#include "data/data_peer.h"
#include "data/data_session.h"
#include "ext/safegram_archive.h"
#include "ext/safegram_metadata.h"
#include "ext/safegram_settings.h"
#include "lang/lang_keys.h"
#include "main/main_session.h"
#include "settings/settings_common.h"
#include "ui/boxes/single_choice_box.h"
#include "ui/layers/generic_box.h"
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

#include <QtCore/QRegularExpression>

namespace SafeGram {
namespace {

[[nodiscard]] QString FilterActionLabel(int action) {
	switch (action) {
	case 0: return u"Hide"_q;
	case 1: return u"Spoiler"_q;
	case 2: return u"Strip match"_q;
	default: return u"Hide"_q;
	}
}

void ShowAddRegexRuleBox(not_null<Window::SessionController*> controller) {
	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Add Regex Message Filter"_q));
		const auto container = box->verticalLayout();

		const auto patternField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"Regex pattern (e.g. Subscribe to @promo.*)"_q)),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto sampleField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"Test message text (live tester)"_q)),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto statusLabel = container->add(
			object_ptr<Ui::FlatLabel>(
				container,
				u"Enter a pattern to test."_q,
				st::boxLabel),
			st::boxRowPadding);

		const auto selectedAction = box->lifetime().make_state<int>(2);
		const auto actionLabel = box->lifetime().make_state<rpl::variable<QString>>(
			FilterActionLabel(*selectedAction));
		const auto actionBtn = ::Settings::AddButtonWithLabel(
			container,
			rpl::single(u"Action on Match"_q),
			actionLabel->value(),
			st::settingsButtonNoIcon);
		actionBtn->addClickHandler([=] {
			controller->show(Box([=](not_null<Ui::GenericBox*> b) {
				SingleChoiceBox(b, {
					.title = rpl::single(u"Filter Action"_q),
					.options = {
						u"Hide entire message"_q,
						u"Wrap message in spoiler"_q,
						u"Strip matched promo footer"_q,
					},
					.initialSelection = *selectedAction,
					.callback = [=](int idx) {
						*selectedAction = std::clamp(idx, 0, 2);
						*actionLabel = FilterActionLabel(*selectedAction);
					},
				});
			}));
		});

		const auto updateTest = [=] {
			const auto pat = patternField->getLastText().trimmed();
			if (pat.isEmpty()) {
				statusLabel->setText(u"Enter a pattern to test."_q);
				return;
			}
			QRegularExpression re(pat, QRegularExpression::CaseInsensitiveOption);
			if (!re.isValid()) {
				statusLabel->setText(u"Invalid regex: "_q + re.errorString());
				return;
			}
			const auto sample = sampleField->getLastText();
			if (sample.isEmpty()) {
				statusLabel->setText(u"Valid regex. Type sample text above to test."_q);
				return;
			}
			statusLabel->setText(re.match(sample).hasMatch()
				? u"Match found!"_q
				: u"No match on sample text."_q);
		};
		patternField->changes() | rpl::on_next(updateTest, box->lifetime());
		sampleField->changes() | rpl::on_next(updateTest, box->lifetime());

		box->addButton(tr::lng_settings_save(), [=] {
			const auto pat = patternField->getLastText().trimmed();
			QRegularExpression re(pat, QRegularExpression::CaseInsensitiveOption);
			if (pat.isEmpty() || !re.isValid()) {
				controller->showToast(u"Enter a valid regular expression."_q);
				return;
			}
			auto rules = ArchiveStore::Instance().regexFilters();
			rules.push_back({
				.pattern = pat,
				.action = *selectedAction,
				.enabled = true,
			});
			ArchiveStore::Instance().setRegexFilters(std::move(rules));
			box->closeBox();
			ShowRegexFiltersBox(controller);
		});
		box->addButton(tr::lng_cancel(), [=] { box->closeBox(); });
		box->setFocusCallback([=] { patternField->setFocusFast(); });
	}));
}

} // namespace

QString StripZalgo(const QString &text) {
	if (text.isEmpty()) {
		return text;
	}
	QString out;
	out.reserve(text.size());
	int combiningRun = 0;
	for (const auto ch : text) {
		const auto cat = ch.category();
		if (cat == QChar::Mark_NonSpacing || cat == QChar::Mark_Enclosing) {
			if (++combiningRun <= 2) {
				out.append(ch);
			}
		} else {
			combiningRun = 0;
			out.append(ch);
		}
	}
	return out;
}

TextWithEntities ApplyMessageFilters(
		TextWithEntities text,
		bool applyZalgo,
		bool applyRegex) {
	if (text.text.isEmpty()) {
		return text;
	}
	if (applyZalgo) {
		const auto cleaned = StripZalgo(text.text);
		if (cleaned.size() != text.text.size()) {
			text.text = cleaned;
			text.entities.clear();
		}
	}
	if (!applyRegex) {
		return text;
	}
	const auto rules = ArchiveStore::Instance().regexFilters();
	for (const auto &rule : rules) {
		if (!rule.enabled || rule.pattern.isEmpty()) {
			continue;
		}
		QRegularExpression re(
			rule.pattern,
			QRegularExpression::CaseInsensitiveOption);
		if (!re.isValid() || !re.match(text.text).hasMatch()) {
			continue;
		}
		if (rule.action == 0) {
			return { u"[Filtered by SafeGram]"_q };
		} else if (rule.action == 1) {
			return Ui::Text::Wrapped(std::move(text), EntityType::Spoiler);
		} else if (rule.action == 2) {
			auto stripped = text.text;
			stripped.remove(re);
			stripped = stripped.trimmed();
			text.text = stripped;
			text.entities.clear();
		}
	}
	return text;
}

void ShowRegexFiltersBox(not_null<Window::SessionController*> controller) {
	const auto rules = ArchiveStore::Instance().regexFilters();
	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Regex Message Filters"_q));
		const auto container = box->verticalLayout();

		if (rules.empty()) {
			container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					u"No regex rules yet. Add rules to hide spam, spoiler keywords, or strip channel promo footers."_q,
					st::boxLabel),
				st::boxRowPadding);
		} else {
			for (int i = 0; i < int(rules.size()); ++i) {
				const auto &rule = rules[i];
				Ui::AddSubsectionTitle(
					container,
					rpl::single(u"%1  •  %2"_q
						.arg(FilterActionLabel(rule.action))
						.arg(rule.enabled ? u"Active"_q : u"Paused"_q)));
				const auto lbl = container->add(
					object_ptr<Ui::FlatLabel>(container, rule.pattern, st::boxLabel),
					st::boxRowPadding);
				lbl->setSelectable(true);

				const auto removeBtn = ::Settings::AddButtonWithIcon(
					container,
					rpl::single(u"Remove Rule"_q),
					st::settingsButton,
					{ &st::menuIconLeaveAttention });
				removeBtn->addClickHandler([=] {
					auto next = ArchiveStore::Instance().regexFilters();
					if (i >= 0 && i < int(next.size())) {
						next.erase(next.begin() + i);
						ArchiveStore::Instance().setRegexFilters(std::move(next));
					}
					box->closeBox();
					ShowRegexFiltersBox(controller);
				});
				Ui::AddDivider(container);
			}
		}

		box->addLeftButton(rpl::single(u"Add Rule"_q), [=] {
			box->closeBox();
			ShowAddRegexRuleBox(controller);
		});
		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
	}));
}

void ShowEditAliasBox(
		not_null<Window::SessionController*> controller,
		not_null<PeerData*> peer) {
	const auto accountId = peer->session().userId().bare;
	const auto peerId = peer->id.value;
	const auto currentAlias = ArchiveStore::Instance().peerAlias(accountId, peerId);
	const auto currentNote = ArchiveStore::Instance().peerNote(accountId, peerId);

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Local Alias & Private Note"_q));
		const auto container = box->verticalLayout();

		container->add(
			object_ptr<Ui::FlatLabel>(
				container,
				u"Chat: %1 (%2)"_q.arg(peer->name(), FormatPeerId(peer->id)),
				st::boxLabel),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto aliasField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"Local alias (leave empty for original name)"_q),
				currentAlias),
			st::boxRowPadding);
		aliasField->setMaxLength(64);
		Ui::AddSkip(container);

		const auto noteField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				Ui::InputField::Mode::MultiLine,
				rpl::single(u"Private note (this device only)"_q),
				currentNote),
			st::boxRowPadding);

		const auto save = [=] {
			ArchiveStore::Instance().setPeerAliasAndNote(
				accountId,
				peerId,
				aliasField->getLastText(),
				noteField->getLastText());
			box->closeBox();
			controller->showToast(u"Local alias & note saved."_q);
		};
		box->addButton(tr::lng_settings_save(), save);
		box->addButton(tr::lng_cancel(), [=] { box->closeBox(); });
		box->setFocusCallback([=] { aliasField->setFocusFast(); });
	}));
}

void ShowLocalPinsBox(not_null<Window::SessionController*> controller) {
	const auto accountId = controller->session().userId().bare;
	const auto pins = ArchiveStore::Instance().localPins(accountId);

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Unlimited Local Pins"_q));
		const auto container = box->verticalLayout();

		if (pins.empty()) {
			container->add(
				object_ptr<Ui::FlatLabel>(
					container,
					u"No locally pinned chats yet. Enable Unlimited Local Pins, then right-click a chat → Pin Locally."_q,
					st::boxLabel),
				st::boxRowPadding);
		} else {
			auto &owner = controller->session().data();
			for (const auto &k : pins) {
				const auto peer = owner.peerLoaded(PeerId(k.peerId));
				const auto alias = Settings::Instance().localChatAliases()
					? ArchiveStore::Instance().peerAlias(accountId, k.peerId)
					: QString();
				const auto title = !alias.isEmpty()
					? alias
					: (peer ? peer->name() : FormatPeerId(PeerId(k.peerId)));
				const auto openBtn = ::Settings::AddButtonWithIcon(
					container,
					rpl::single(title),
					st::settingsButton,
					{ &st::menuIconPin });
				openBtn->addClickHandler([=] {
					box->closeBox();
					controller->showPeerHistory(PeerId(k.peerId));
				});

				const auto unpinBtn = ::Settings::AddButtonWithIcon(
					container,
					rpl::single(u"Remove Local Pin"_q),
					st::settingsButtonNoIcon);
				unpinBtn->addClickHandler([=] {
					ArchiveStore::Instance().toggleLocalPin(accountId, k.peerId);
					box->closeBox();
					ShowLocalPinsBox(controller);
				});
				Ui::AddDivider(container);
			}
		}

		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
	}));
}

} // namespace SafeGram
