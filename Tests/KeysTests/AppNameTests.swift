import Testing
@testable import Keys

@Suite("App name")
struct AppNameTests {
    @Test(arguments: [["pt-BR"], ["pt-PT"], ["pt-BR", "en-US"]])
    func anyPortugueseGetsPortuguese(_ preferences: [String]) {
        #expect(interfaceLanguage(for: preferences) == "pt-BR")
    }

    @Test func aLanguageTheAppDoesNotSpeakFallsBackToEnglish() {
        #expect(interfaceLanguage(for: ["fr-FR"]) == "en")
        #expect(interfaceLanguage(for: ["fr-FR", "es-ES"]) == "es")
    }

    @Test(arguments: ["pt-BR", "en", "es"])
    func theNameIsKeysInEveryLanguage(language: String) {
        #expect(appName == "Keys")
        #expect(finderName(in: language) == "Keys/Keys")
    }

    /// "Chaves" is the word for what a project keeps, never the app: "o Chaves", "do Chaves".
    @Test func noTextCallsTheAppChaves() {
        let articles = ["o", "do", "no", "ao", "pelo"]
        let wrong = localizedKeysInSources().filter { text in
            articles.contains { " \(text) ".lowercased().contains(" \($0) chaves ") }
        }
        #expect(wrong.isEmpty)
    }

    @Test func theKeysTabIsNotTheAppsName() {
        #expect(keysTabName(in: "pt-BR") == "Chaves")
        #expect(keysTabName(in: "en") == "Keys")
        #expect(keysTabName(in: "es") == "Claves")
    }
}
