/**
 * VaultCore Application Logic
 * Handles Tab Switching, Strength Analysis, Password Generation, and HIBP Scanning.
 */

document.addEventListener('DOMContentLoaded', () => {
  /* ==========================================================================
     Tab Navigation System
     ========================================================================== */
  const tabBtns = document.querySelectorAll('.tab-btn');
  const tabPanels = document.querySelectorAll('.tab-panel');

  tabBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      // Remove active classes
      tabBtns.forEach(b => b.classList.remove('active'));
      tabPanels.forEach(p => p.classList.remove('active'));

      // Add active to clicked and corresponding panel
      btn.classList.add('active');
      const targetPanel = document.getElementById(btn.getAttribute('data-tab'));
      if (targetPanel) {
        targetPanel.classList.add('active');
      }
    });
  });

  /* ==========================================================================
     Password Visibility Toggles
     ========================================================================== */
  const setupVisibilityToggle = (btnId, inputId) => {
    const btn = document.getElementById(btnId);
    const input = document.getElementById(inputId);
    if (!btn || !input) return;

    btn.addEventListener('click', () => {
      const type = input.getAttribute('type') === 'password' ? 'text' : 'password';
      input.setAttribute('type', type);
      
      const icon = btn.querySelector('i');
      if (type === 'text') {
        icon.classList.remove('fa-eye');
        icon.classList.add('fa-eye-slash');
      } else {
        icon.classList.remove('fa-eye-slash');
        icon.classList.add('fa-eye');
      }
    });
  };

  setupVisibilityToggle('toggle-strength-visibility', 'strength-input');
  setupVisibilityToggle('toggle-pwned-visibility', 'pwned-input');

  /* ==========================================================================
     Strength Checker Logic
     ========================================================================== */
  const strengthInput = document.getElementById('strength-input');
  
  // UI Elements
  const statusText = document.getElementById('strength-status-text');
  const progressBar = document.getElementById('strength-progress');
  
  // Metrics Elements
  const entropyVal = document.getElementById('entropy-value');
  const poolSizeVal = document.getElementById('pool-size');
  const crackGpuVal = document.getElementById('crack-time-gpu');
  const crackOnlineVal = document.getElementById('crack-time-online');

  // Checklist Elements
  const chkLength = document.getElementById('req-length');
  const chkUpper = document.getElementById('req-upper');
  const chkLower = document.getElementById('req-lower');
  const chkNumber = document.getElementById('req-number');
  const chkSpecial = document.getElementById('req-special');

  const analyzePassword = (pwd) => {
    // 1. Checklist Evaluation
    const hasLength = pwd.length >= 12;
    const hasUpper = /[A-Z]/.test(pwd);
    const hasLower = /[a-z]/.test(pwd);
    const hasNumber = /[0-9]/.test(pwd);
    const hasSpecial = /[^A-Za-z0-9]/.test(pwd);

    chkLength.classList.toggle('valid', hasLength);
    chkUpper.classList.toggle('valid', hasUpper);
    chkLower.classList.toggle('valid', hasLower);
    chkNumber.classList.toggle('valid', hasNumber);
    chkSpecial.classList.toggle('valid', hasSpecial);

    // 2. Pool Size Calculation
    let poolSize = 0;
    if (hasLower) poolSize += 26;
    if (hasUpper) poolSize += 26;
    if (hasNumber) poolSize += 10;
    if (hasSpecial) poolSize += 32; // Approx symbols on standard keyboard

    poolSizeVal.textContent = poolSize > 0 ? `${poolSize} chars` : '0 chars';

    // 3. Entropy Calculation (H = L * log2(R))
    let entropy = 0;
    if (pwd.length > 0 && poolSize > 0) {
      entropy = pwd.length * Math.log2(poolSize);
    }
    
    // 4. Crack Time Estimation
    // Assumptions:
    // Offline Fast GPU: 100 Billion Hashes/sec (1e11)
    // Online Throttled: 100 Hashes/sec
    const gpuRate = 1e11;
    const onlineRate = 100;
    
    // Number of possible combinations = 2^entropy
    // Average time to crack = combinations / (2 * rate)
    const formatTime = (seconds) => {
      if (seconds < 1) return 'Instant';
      if (seconds < 60) return `${Math.round(seconds)} sec`;
      if (seconds < 3600) return `${Math.round(seconds/60)} min`;
      if (seconds < 86400) return `${Math.round(seconds/3600)} hr`;
      if (seconds < 31536000) return `${Math.round(seconds/86400)} days`;
      const years = seconds / 31536000;
      if (years < 100) return `${Math.round(years)} yrs`;
      if (years < 1000) return 'Centuries';
      return 'Millennia+';
    };

    if (entropy === 0) {
      entropyVal.textContent = '0 bits';
      crackGpuVal.textContent = 'Instant';
      crackOnlineVal.textContent = 'Instant';
    } else {
      entropyVal.textContent = `${Math.round(entropy)} bits`;
      const combinations = Math.pow(2, entropy);
      crackGpuVal.textContent = formatTime(combinations / (2 * gpuRate));
      crackOnlineVal.textContent = formatTime(combinations / (2 * onlineRate));
    }

    // 5. Overall Status & Progress Bar update
    updateStrengthUI(entropy, pwd.length);
    return entropy;
  };

  const updateStrengthUI = (entropy, length) => {
    // Reset classes
    progressBar.className = 'meter-fill';
    statusText.className = '';

    if (length === 0) {
      statusText.textContent = 'No Password';
      statusText.classList.add('status-none');
      progressBar.classList.add('fill-none');
      return;
    }

    // Basic heuristic grading based on entropy bits
    // < 35 = Weak
    // 35 - 59 = Fair
    // 60 - 79 = Good
    // 80 - 119 = Strong
    // >= 120 = Secure
    if (entropy < 35) {
      statusText.textContent = 'Weak';
      statusText.classList.add('status-weak');
      progressBar.classList.add('fill-weak');
    } else if (entropy < 60) {
      statusText.textContent = 'Fair';
      statusText.classList.add('status-fair');
      progressBar.classList.add('fill-fair');
    } else if (entropy < 80) {
      statusText.textContent = 'Good';
      statusText.classList.add('status-good');
      progressBar.classList.add('fill-good');
    } else if (entropy < 120) {
      statusText.textContent = 'Strong';
      statusText.classList.add('status-strong');
      progressBar.classList.add('fill-strong');
    } else {
      statusText.textContent = 'Very Secure';
      statusText.classList.add('status-secure');
      progressBar.classList.add('fill-secure');
    }
  };

  strengthInput.addEventListener('input', (e) => {
    analyzePassword(e.target.value);
  });


  /* ==========================================================================
     Password Generator Logic
     ========================================================================== */
  const genSlider = document.getElementById('gen-length-slider');
  const genLenVal = document.getElementById('length-val-display');
  const btnGenerate = document.getElementById('trigger-generate-btn');
  const btnRegenerate = document.getElementById('regenerate-btn');
  const btnCopy = document.getElementById('copy-generated-btn');
  const displayOut = document.getElementById('generated-password-display');
  const previewBadge = document.getElementById('gen-strength-badge');

  // Options
  const optUpper = document.getElementById('gen-opt-upper');
  const optLower = document.getElementById('gen-opt-lower');
  const optNumber = document.getElementById('gen-opt-numbers');
  const optSymbol = document.getElementById('gen-opt-symbols');
  const optAmbiguous = document.getElementById('gen-opt-ambiguous');

  const CHAR_SETS = {
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower: 'abcdefghijklmnopqrstuvwxyz',
    number: '0123456789',
    symbol: '!@#$%^&*()_+~`|}{[]:;?><,./-='
  };

  const AMBIGUOUS_CHARS = 'il1Lo0O';

  // Update slider value display
  genSlider.addEventListener('input', (e) => {
    genLenVal.textContent = e.target.value;
  });

  const generatePassword = () => {
    const length = parseInt(genSlider.value);
    let charset = '';
    
    if (optUpper.checked) charset += CHAR_SETS.upper;
    if (optLower.checked) charset += CHAR_SETS.lower;
    if (optNumber.checked) charset += CHAR_SETS.number;
    if (optSymbol.checked) charset += CHAR_SETS.symbol;

    if (charset === '') {
      showToast('Please select at least one character type!', 'error');
      return;
    }

    if (optAmbiguous.checked) {
      // Remove ambiguous characters from the built charset
      charset = charset.split('').filter(char => !AMBIGUOUS_CHARS.includes(char)).join('');
    }

    let password = '';
    const randomValues = new Uint32Array(length);
    window.crypto.getRandomValues(randomValues);

    for (let i = 0; i < length; i++) {
      password += charset[randomValues[i] % charset.length];
    }

    // Display
    displayOut.textContent = password;
    displayOut.classList.remove('placeholder');

    // Update mini-preview badge
    const tempEntropy = password.length * Math.log2(charset.length);
    previewBadge.className = 'badge';
    if (tempEntropy < 35) { previewBadge.textContent = 'Weak'; previewBadge.classList.add('bg-weak'); }
    else if (tempEntropy < 60) { previewBadge.textContent = 'Fair'; previewBadge.classList.add('bg-fair'); }
    else if (tempEntropy < 80) { previewBadge.textContent = 'Good'; previewBadge.classList.add('bg-good'); }
    else if (tempEntropy < 120) { previewBadge.textContent = 'Strong'; previewBadge.classList.add('bg-strong'); }
    else { previewBadge.textContent = 'Secure'; previewBadge.classList.add('bg-secure'); }
  };

  btnGenerate.addEventListener('click', generatePassword);
  btnRegenerate.addEventListener('click', generatePassword);

  // Auto-generate on toggle change
  const toggles = [optUpper, optLower, optNumber, optSymbol, optAmbiguous, genSlider];
  toggles.forEach(t => t.addEventListener('change', () => {
    if (!displayOut.classList.contains('placeholder')) {
      generatePassword();
    }
  }));

  // Copy functionality
  btnCopy.addEventListener('click', async () => {
    if (displayOut.classList.contains('placeholder')) return;
    
    try {
      await navigator.clipboard.writeText(displayOut.textContent);
      showToast('Password copied to clipboard!', 'success');
      
      // Visual feedback on button
      const icon = btnCopy.querySelector('i');
      icon.className = 'fa-solid fa-check';
      setTimeout(() => {
        icon.className = 'fa-regular fa-copy';
      }, 2000);
    } catch (err) {
      showToast('Failed to copy password.', 'error');
    }
  });


  /* ==========================================================================
     Breach Scanner (Have I Been Pwned API)
     ========================================================================== */
  const pwnedInput = document.getElementById('pwned-input');
  const btnScan = document.getElementById('scan-password-btn');
  const btnScanCurrent = document.getElementById('scan-current-btn');
  const pwnedLoading = document.getElementById('pwned-loading');
  const pwnedResult = document.getElementById('pwned-result');

  // Hash password using Web Crypto API
  async function sha1(str) {
    const buffer = new TextEncoder().encode(str);
    const hash = await crypto.subtle.digest('SHA-1', buffer);
    return Array.from(new Uint8Array(hash))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('').toUpperCase();
  }

  const checkPwnedStatus = async (password) => {
    if (!password) {
      showToast('Please enter a password to scan.', 'error');
      return;
    }

    // UI State: Loading
    pwnedResult.classList.add('hidden');
    pwnedLoading.classList.remove('hidden');
    btnScan.disabled = true;

    try {
      // 1. Hash locally
      const hash = await sha1(password);
      const prefix = hash.substring(0, 5);
      const suffix = hash.substring(5);

      // 2. Fetch k-Anonymity range
      const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
      if (!response.ok) throw new Error('API fetch failed');
      
      const text = await response.text();
      
      // 3. Search local results
      const lines = text.split('\n');
      let foundCount = 0;
      
      for (let line of lines) {
        const [lineSuffix, count] = line.split(':');
        if (lineSuffix.trim() === suffix) {
          foundCount = parseInt(count.trim(), 10);
          break;
        }
      }

      // 4. Update UI
      pwnedLoading.classList.add('hidden');
      pwnedResult.classList.remove('hidden');

      if (foundCount > 0) {
        pwnedResult.innerHTML = `
          <div class="pwn-result-body">
            <div class="pwn-result-icon breached">
              <i class="fa-solid fa-triangle-exclamation"></i>
            </div>
            <div class="pwn-result-text">
              <h4>Password Compromised!</h4>
              <p>This password has been seen <span>${foundCount.toLocaleString()}</span> times in known data breaches. It is highly recommended to <strong>never use this password</strong>.</p>
            </div>
          </div>
        `;
      } else {
        pwnedResult.innerHTML = `
          <div class="pwn-result-body">
            <div class="pwn-result-icon secure">
              <i class="fa-solid fa-shield-check"></i>
            </div>
            <div class="pwn-result-text">
              <h4>No Leaks Detected</h4>
              <p>Excellent! This password was not found in any known public data breaches.</p>
            </div>
          </div>
        `;
      }

    } catch (err) {
      pwnedLoading.classList.add('hidden');
      showToast('Error checking breach database. Please try again later.', 'error');
      console.error(err);
    } finally {
      btnScan.disabled = false;
    }
  };

  btnScan.addEventListener('click', () => {
    checkPwnedStatus(pwnedInput.value);
  });

  btnScanCurrent.addEventListener('click', () => {
    const currentVal = strengthInput.value;
    if (currentVal) {
      pwnedInput.value = currentVal;
      checkPwnedStatus(currentVal);
    } else {
      showToast('No password currently in the analyzer.', 'error');
    }
  });


  /* ==========================================================================
     Toast Notification System
     ========================================================================== */
  const toastContainer = document.getElementById('toast-container');

  const showToast = (message, type = 'info') => {
    const toast = document.createElement('div');
    toast.className = 'toast';
    
    let iconClass = 'fa-solid fa-circle-info';
    if (type === 'success') iconClass = 'fa-solid fa-circle-check';
    if (type === 'error') iconClass = 'fa-solid fa-circle-exclamation';

    toast.innerHTML = `<i class="${iconClass}"></i> <span>${message}</span>`;
    toastContainer.appendChild(toast);

    // Auto remove
    setTimeout(() => {
      toast.classList.add('fade-out');
      toast.addEventListener('animationend', () => {
        toast.remove();
      });
    }, 3000);
  };

});
