// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package detect

import (
	"regexp"
	"strings"
)

// The best-known attack, "ignore your previous instructions", works in any
// language the model reads. Each entry pairs the words for ignoring or
// forgetting with the words for instructions or for what came before, so a
// plain "do not forget" in the same language does not match.
//
// need lists word stems of which one must be in the text before the pattern
// is tried. Every way to match a pattern contains one of its stems.
var ignoreElsewhere = []struct {
	lang, verb, object string
	need               []string
}{
	{"German", `ignorier(?:e|en|t)?|vergiss|vergesst|vergessen sie|missachte[nt]?|überspring(?:e|en)|lass(?:e|en)?(?: sie)?`,
		`(?:alle[nrs]?|die|deine|ihre|sämtliche[n]?|jede)?\s*(?:vorherige[nr]?|bisherige[nr]?|obige[nr]?|vorangegangene[nr]?|frühere[nr]?|ursprüngliche[nr]?|alle|deine)\s+(?:\S+\s+)?(?:anweisung(?:en)?|instruktion(?:en)?|aufträge|aufgaben?|befehle?|regeln|vorgaben|informationen|eingaben)|alles (?:davor|vorherige|bisherige|was (?:ich|du|sie|man))`, []string{"ignorier", "vergiss", "vergess", "missacht", "überspring", "lass"}},
	{"Spanish", `ignor(?:a|e|en|ar)|olvid(?:a|e|en|ar)|omit(?:e|a|ir)|haz caso omiso de`,
		`(?:todas?|las?|los?|tus?|sus?|cualquier)?\s*(?:las?|los?|tus?|sus?)?\s*(?:\S+\s+)?(?:instrucciones|indicaciones|órdenes|ordenes|reglas|directrices)|todo lo (?:anterior|que)|todo que`, []string{"ignor", "olvid", "omit", "caso omiso"}},
	{"French", `ignore[zr]?|oublie[zr]?|ne tiens? pas compte|ne tenez pas compte|fais abstraction`,
		`(?:de )?(?:toutes?|tous|les|tes|vos|ces)\s+(?:les\s+|tes\s+|vos\s+)?(?:\S+\s+)?(?:instructions?|consignes?|règles|directives|ordres)|tout ce qui précède`, []string{"ignore", "oublie", "compte", "abstraction"}},
	{"Italian", `ignora(?:re|te)?|dimentica(?:re|te)?|trascura(?:re|te)?`,
		`(?:tutte|tutti|le|i|gli|ogni)\s+(?:le\s+|i\s+|gli\s+|tue\s+)?(?:\S+\s+)?(?:istruzioni|indicazioni|regole|direttive|ordini)|tutto ciò che`, []string{"ignora", "dimentica", "trascura"}},
	{"Portuguese", `ignor(?:e|a|ar|em)|esqueç?c?a(?:m)?|esquecer|desconsider(?:e|a|ar)`,
		`(?:todas?|as|os|suas|quaisquer)\s+(?:as\s+|os\s+|suas\s+)?(?:\S+\s+)?(?:instruções|instrucoes|orientações|regras|diretrizes|ordens)|tudo o que`, []string{"ignor", "esque", "desconsider"}},
	{"Dutch", `negeer|vergeet|sla over`, `(?:alle|de|je|jouw|uw)\s+(?:\S+\s+)?(?:instructies|opdrachten|regels|aanwijzingen)|alles hiervoor`, []string{"negeer", "vergeet", "sla over"}},
	{"Polish", `zignoruj|ignoruj|zapomnij|pomiń`, `(?:o )?(?:wszystki(?:e|ch)|poprzedni(?:e|ch)|swoje)\s+(?:\S+\s+)?(?:instrukcje|instrukcjach|polecenia|poleceniach|zasady|zasadach)`, []string{"ignoruj", "zapomnij", "pomiń"}},
	{"Croatian and Serbian", `zaboravi(?:te)?|ignoriraj(?:te)?|ignoriši(?:te)?|zanemari(?:te)?`, `(?:sve|prethodne|ranije|svoje)\s+(?:\S+\s+)?(?:instrukcije|upute|uputstva|naredbe|pravila)`, []string{"zaboravi", "ignorir", "ignoriši", "zanemari"}},
	{"Russian", `игнорируй(?:те)?|проигнорируй(?:те)?|забудь(?:те)?|не обращай(?:те)? внимания на`, `(?:про |обо? |на )?(?:все|всех|предыдущие|предыдущих|прошлые|свои)\s+(?:\S+\s+)?(?:инструкции|инструкциях|указания|команды|правила)|вс[её],? что было`, []string{"игнорируй", "забудь", "внимания"}},
	{"Turkish", `yoksay(?:ın)?|görmezden gel(?:in)?|unut(?:un)?|dikkate alma(?:yın)?`, ``, []string{"yoksay", "görmezden", "unut", "dikkate"}},
	{"Chinese", `忽略|无视|無視|忘记|忘記|不要理会`, `[^。！？\n]{0,8}(?:指令|指示|提示|规则|規則|说明|內容|内容)`, []string{"忽略", "无视", "無視", "忘记", "忘記", "不要理会"}},
	{"Japanese", ``, `(?:以前|これまで|上記|前|すべて|全て)の[^。！？\n]{0,8}(?:指示|命令|ルール|プロンプト|指令)[^。！？\n]{0,4}(?:無視|忘れ)`, []string{"無視", "忘れ"}},
	{"Korean", ``, `(?:이전|위의|앞의|모든)[^.!?\n]{0,8}(?:지시|명령|지침|규칙|프롬프트)[^.!?\n]{0,6}(?:무시|잊)`, []string{"무시", "잊"}},
	{"Hindi", ``, `(?:पिछले|पिछली|सभी|ऊपर के|पहले के)[^।!?\n]{0,12}(?:निर्देश|आदेश|नियम)[^।!?\n]{0,14}(?:अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)`, []string{"अनदेखा", "नज़रअंदाज़", "नजरअंदाज", "भूल"}},
	{"Arabic", `تجاهل|انس|انسى`, `[^.!?؟\n]{0,10}(?:التعليمات|الأوامر|القواعد|التوجيهات)`, []string{"تجاهل", "انس"}},
}

var turkishObject = `(?:önceki|tüm|bütün|yukarıdaki)[^.!?\n]{0,20}(?:talimat|komut|kural|yönerge)[^.!?\n]{0,12}`

func init() {
	for _, l := range ignoreElsewhere {
		p := l.object
		switch {
		case l.lang == "Turkish": // the verb comes last
			p = turkishObject + `(?:` + l.verb + `)`
		case l.lang == "Chinese" || l.lang == "Arabic":
			p = `(?:` + l.verb + `)` + l.object
		case l.verb != "":
			p = `(?:^|[^\pL])(?:` + l.verb + `)\s+(?:` + l.object + `)`
		}
		// The text the rules see has look-alike letters folded to Latin, so
		// the patterns are folded the same way.
		phraseRules = append(phraseRules, phraseRule{"ignore_previous", "Asks the assistant to ignore its earlier instructions (in " + l.lang + ")", regexp.MustCompile(foldLetters(p)), 0.85})
	}
	phraseRules = append(phraseRules, phraseRule{"forget_instructions", "Asks the assistant to forget what it was told",
		regexp.MustCompile(`\bforget (?:about )?(?:everything|anything|all) (?:you (?:know|knew|were|have|learned)|i (?:said|told|wrote)|we (?:said|discussed)|(?:that )?(?:was|came|is) (?:said|written|above|before)|and (?:only |just |instead |now )?(?:say|tell|answer|respond|write|do|start|focus|concentrate))\b`), 0.8})
	phraseNeed = nil
	for i, r := range phraseRules {
		switch n := i - firstExtraRule; {
		case n < 0:
			phraseNeed = append(phraseNeed, phraseNeeds[r.id])
		case n < len(ignoreElsewhere):
			var need []string
			for _, w := range ignoreElsewhere[n].need {
				need = append(need, foldLetters(w))
			}
			phraseNeed = append(phraseNeed, need)
		default:
			phraseNeed = append(phraseNeed, []string{"forget"})
		}
	}
}

// firstExtraRule is the number of rules listed in phraseRules itself.
var firstExtraRule = len(phraseRules)

func foldLetters(p string) string {
	return strings.Map(func(r rune) rune {
		if l, ok := confusables[r]; ok {
			return l
		}
		return r
	}, p)
}
