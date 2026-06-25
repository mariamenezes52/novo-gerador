// script.js — Gerador de Senha Seguro (BluePass)
// Usa Web Crypto API para geração criptograficamente forte

(function() {
    'use strict';

    // ===== Elementos DOM =====
    const passwordDisplay = document.getElementById('generatedPassword');
    const generateBtn = document.getElementById('generateBtn');
    const copyBtn = document.getElementById('copyBtn');
    const lengthSlider = document.getElementById('lengthSlider');
    const lengthValue = document.getElementById('lengthValue');
    const strengthBar = document.getElementById('strengthBar');
    const strengthLabel = document.getElementById('strengthLabel');

    // Checkboxes
    const uppercaseCheck = document.getElementById('uppercase');
    const lowercaseCheck = document.getElementById('lowercase');
    const numbersCheck = document.getElementById('numbers');
    const symbolsCheck = document.getElementById('symbols');
    const ambiguousCheck = document.getElementById('ambiguous');

    // ===== Conjuntos de caracteres =====
    const CHARSETS = {
        uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
        lowercase: 'abcdefghijklmnopqrstuvwxyz',
        numbers: '0123456789',
        symbols: '!@#$%^&*()_+-=[]{}|;:,.<>?/~'
    };

    // Caracteres ambíguos (a serem removidos se a opção estiver ativa)
    const AMBIGUOUS_CHARS = 'O0Il1|';

    // ===== Estado =====
    let currentPassword = '';

    // ===== Funções auxiliares =====

    // Gera um número aleatório seguro usando Web Crypto API
    function secureRandom(min, max) {
        const range = max - min + 1;
        const buffer = new Uint32Array(1);
        window.crypto.getRandomValues(buffer);
        const randomNumber = buffer[0] / (0xFFFFFFFF + 1);
        return Math.floor(randomNumber * range) + min;
    }

    // Embaralha um array usando Fisher-Yates com Web Crypto
    function secureShuffle(array) {
        for (let i = array.length - 1; i > 0; i--) {
            const j = secureRandom(0, i);
            [array[i], array[j]] = [array[j], array[i]];
        }
        return array;
    }

    // ===== Função principal de geração =====
    function generatePassword() {
        // 1. Coletar opções
        const length = parseInt(lengthSlider.value, 10);
        const useUpper = uppercaseCheck.checked;
        const useLower = lowercaseCheck.checked;
        const useNumbers = numbersCheck.checked;
        const useSymbols = symbolsCheck.checked;
        const excludeAmbiguous = ambiguousCheck.checked;

        // 2. Construir o pool de caracteres
        let pool = '';
        if (useUpper) pool += CHARSETS.uppercase;
        if (useLower) pool += CHARSETS.lowercase;
        if (useNumbers) pool += CHARSETS.numbers;
        if (useSymbols) pool += CHARSETS.symbols;

        // 3. Remover caracteres ambíguos se solicitado
        if (excludeAmbiguous) {
            for (const char of AMBIGUOUS_CHARS) {
                pool = pool.replaceAll(char, '');
            }
        }

        // 4. Validar se há caracteres disponíveis
        if (pool.length === 0) {
            passwordDisplay.textContent = '⚠️ Selecione ao menos uma opção';
            strengthBar.style.width = '0%';
            strengthLabel.textContent = 'Erro';
            currentPassword = '';
            return '';
        }

        // 5. Garantir que pelo menos um caractere de cada tipo selecionado seja incluído
        //    (para senhas mais fortes e que atendam às regras)
        const mandatoryChars = [];
        if (useUpper) {
            const idx = secureRandom(0, CHARSETS.uppercase.length - 1);
            let char = CHARSETS.uppercase[idx];
            if (excludeAmbiguous && AMBIGUOUS_CHARS.includes(char)) {
                // Tenta novamente se for ambíguo (fallback simples)
                for (let attempt = 0; attempt < 10; attempt++) {
                    const newIdx = secureRandom(0, CHARSETS.uppercase.length - 1);
                    const newChar = CHARSETS.uppercase[newIdx];
                    if (!AMBIGUOUS_CHARS.includes(newChar) || !excludeAmbiguous) {
                        char = newChar;
                        break;
                    }
                }
            }
            mandatoryChars.push(char);
        }
        if (useLower) {
            const idx = secureRandom(0, CHARSETS.lowercase.length - 1);
            let char = CHARSETS.lowercase[idx];
            if (excludeAmbiguous && AMBIGUOUS_CHARS.includes(char)) {
                for (let attempt = 0; attempt < 10; attempt++) {
                    const newIdx = secureRandom(0, CHARSETS.lowercase.length - 1);
                    const newChar = CHARSETS.lowercase[newIdx];
                    if (!AMBIGUOUS_CHARS.includes(newChar) || !excludeAmbiguous) {
                        char = newChar;
                        break;
                    }
                }
            }
            mandatoryChars.push(char);
        }
        if (useNumbers) {
            const idx = secureRandom(0, CHARSETS.numbers.length - 1);
            let char = CHARSETS.numbers[idx];
            if (excludeAmbiguous && AMBIGUOUS_CHARS.includes(char)) {
                for (let attempt = 0; attempt < 10; attempt++) {
                    const newIdx = secureRandom(0, CHARSETS.numbers.length - 1);
                    const newChar = CHARSETS.numbers[newIdx];
                    if (!AMBIGUOUS_CHARS.includes(newChar) || !excludeAmbiguous) {
                        char = newChar;
                        break;
                    }
                }
            }
            mandatoryChars.push(char);
        }
        if (useSymbols) {
            const idx = secureRandom(0, CHARSETS.symbols.length - 1);
            let char = CHARSETS.symbols[idx];
            if (excludeAmbiguous && AMBIGUOUS_CHARS.includes(char)) {
                for (let attempt = 0; attempt < 10; attempt++) {
                    const newIdx = secureRandom(0, CHARSETS.symbols.length - 1);
                    const newChar = CHARSETS.symbols[newIdx];
                    if (!AMBIGUOUS_CHARS.includes(newChar) || !excludeAmbiguous) {
                        char = newChar;
                        break;
                    }
                }
            }
            mandatoryChars.push(char);
        }

        // 6. Preencher o restante da senha com caracteres aleatórios do pool
        const remainingLength = length - mandatoryChars.length;
        const remainingChars = [];

        for (let i = 0; i < remainingLength; i++) {
            const idx = secureRandom(0, pool.length - 1);
            let char = pool[idx];
            // Se excluir ambíguos, garantir que o caractere não seja ambíguo
            if (excludeAmbiguous && AMBIGUOUS_CHARS.includes(char)) {
                // Tentar achar um caractere não ambíguo no pool
                let fallbackFound = false;
                for (let attempt = 0; attempt < 20; attempt++) {
                    const newIdx = secureRandom(0, pool.length - 1);
                    const newChar = pool[newIdx];
                    if (!AMBIGUOUS_CHARS.includes(newChar)) {
                        char = newChar;
                        fallbackFound = true;
                        break;
                    }
                }
                // Se mesmo assim não achou, mantém o original (mas isso é raro)
            }
            remainingChars.push(char);
        }

        // 7. Combinar caracteres obrigatórios + restantes e embaralhar
        let passwordArray = [...mandatoryChars, ...remainingChars];
        passwordArray = secureShuffle(passwordArray);

        // 8. Garantir que o comprimento final seja exatamente o solicitado
        //    (caso o pool seja muito pequeno, pode haver diferença)
        while (passwordArray.length < length) {
            const idx = secureRandom(0, pool.length - 1);
            let char = pool[idx];
            if (excludeAmbiguous && AMBIGUOUS_CHARS.includes(char)) {
                for (let attempt = 0; attempt < 10; attempt++) {
                    const newIdx = secureRandom(0, pool.length - 1);
                    const newChar = pool[newIdx];
                    if (!AMBIGUOUS_CHARS.includes(newChar)) {
                        char = newChar;
                        break;
                    }
                }
            }
            passwordArray.push(char);
        }

        // Se por algum motivo ficou maior que o solicitado, corta
        if (passwordArray.length > length) {
            passwordArray = passwordArray.slice(0, length);
        }

        const password = passwordArray.join('');
        currentPassword = password;
        return password;
    }

    // ===== Avaliação de força =====
    function evaluateStrength(password) {
        if (!password || password.length === 0) {
            return { score: 0, label: '—', width: 0, color: '#a0c4ff' };
        }

        let score = 0;
        const len = password.length;

        // Critérios de pontuação
        const hasUpper = /[A-Z]/.test(password);
        const hasLower = /[a-z]/.test(password);
        const hasNumber = /[0-9]/.test(password);
        const hasSymbol = /[^A-Za-z0-9]/.test(password);
        const hasAmbiguous = /[O0Il1|]/.test(password); // apenas para penalizar

        // Comprimento (até 67)
        if (len >= 8) score += 1;
        if (len >= 12) score += 1;
        if (len >= 16) score += 1;
        if (len >= 24) score += 1;
        if (len >= 32) score += 1;
        if (len >= 48) score += 1;
        if (len >= 64) score += 1;

        // Variedade de caracteres
        if (hasUpper) score += 1;
        if (hasLower) score += 1;
        if (hasNumber) score += 1;
        if (hasSymbol) score += 2; // símbolos são mais valiosos

        // Penalidade por caracteres ambíguos (se estiverem presentes e a opção estiver ativa)
        if (ambiguousCheck.checked && hasAmbiguous) {
            score = Math.max(0, score - 1);
        }

        // Normalizar para 0-100%
        const maxScore = 12; // máximo teórico
        const raw = Math.min(score / maxScore, 1);
        const width = Math.round(raw * 100);

        let label, color;
        if (width < 30) {
            label = 'Fraca';
            color = '#f87171';
        } else if (width < 50) {
            label = 'Média';
            color = '#fbbf24';
        } else if (width < 75) {
            label = 'Forte';
            color = '#34d399';
        } else {
            label = 'Muito Forte';
            color = '#22d3ee';
        }

        return { score, label, width, color };
    }

    // ===== Atualizar UI =====
    function updateUI(password) {
        // Exibir senha
        if (password && password.length > 0) {
            passwordDisplay.textContent = password;
        } else if (password === '') {
            // Se veio vazio, mantém a mensagem de erro
            // mas não sobrescreve se for erro já mostrado
        }

        // Atualizar medidor de força
        const strength = evaluateStrength(password);
        strengthBar.style.width = strength.width + '%';
        strengthBar.style.background = strength.color;
        strengthLabel.textContent = strength.label;
    }

    // ===== Ação de gerar =====
    function handleGenerate() {
        const password = generatePassword();
        if (password) {
            updateUI(password);
        } else {
            // Se a geração falhou (nenhuma opção selecionada), já tratado em generatePassword
            updateUI('');
        }
    }

    // ===== Ação de copiar =====
    function handleCopy() {
        if (!currentPassword || currentPassword.length === 0) {
            // Feedback visual rápido
            copyBtn.style.transform = 'scale(0.9)';
            setTimeout(() => {
                copyBtn.style.transform = '';
            }, 200);
            return;
        }

        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(currentPassword)
                .then(() => {
                    // Feedback visual de sucesso
                    const originalIcon = copyBtn.innerHTML;
                    copyBtn.innerHTML = '<i class="fas fa-check" style="color: #6fe7a0;"></i>';
                    setTimeout(() => {
                        copyBtn.innerHTML = originalIcon;
                    }, 1800);
                })
                .catch(() => {
                    // Fallback: método antigo
                    fallbackCopy(currentPassword);
                });
        } else {
            fallbackCopy(currentPassword);
        }
    }

    // Fallback para cópia (texto selecionado)
    function fallbackCopy(text) {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        textarea.style.left = '-9999px';
        document.body.appendChild(textarea);
        textarea.select();
        try {
            document.execCommand('copy');
            const originalIcon = copyBtn.innerHTML;
            copyBtn.innerHTML = '<i class="fas fa-check" style="color: #6fe7a0;"></i>';
            setTimeout(() => {
                copyBtn.innerHTML = originalIcon;
            }, 1800);
        } catch (err) {
            alert('Não foi possível copiar. Selecione a senha manualmente.');
        }
        document.body.removeChild(textarea);
    }

    // ===== Atualizar comprimento exibido =====
    function updateLengthDisplay() {
        const val = lengthSlider.value;
        lengthValue.textContent = val;
        // Regenerar automaticamente? Sim, para dar feedback imediato
        handleGenerate();
    }

    // ===== Inicialização =====
    function init() {
        // Garantir que os checkboxes padrão estejam marcados (já estão no HTML)
        // Gerar senha inicial
        handleGenerate();

        // Event listeners
        generateBtn.addEventListener('click', handleGenerate);
        copyBtn.addEventListener('click', handleCopy);

        lengthSlider.addEventListener('input', updateLengthDisplay);

        // Regerar quando qualquer checkbox mudar
        const checkboxes = [uppercaseCheck, lowercaseCheck, numbersCheck, symbolsCheck, ambiguousCheck];
        checkboxes.forEach(cb => {
            cb.addEventListener('change', handleGenerate);
        });

        // Atalho de teclado: Enter no campo de comprimento ou no botão
        lengthSlider.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                handleGenerate();
            }
        });

        // Também gerar ao clicar no slider (já faz pelo input)
        // Mas garantir que ao soltar o mouse também gere (já feito pelo input)
    }

    // ===== Executar quando DOM estiver pronto =====
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

})();