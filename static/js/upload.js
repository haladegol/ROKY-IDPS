/**
 * ROKY Upload — Drag & drop file upload with pipeline preview
 */
document.addEventListener('DOMContentLoaded', () => {
    const dropZone = document.getElementById('dropZone');
    const fileInput = document.getElementById('fileInput');
    const fileSelected = document.getElementById('fileSelected');
    const fileName = document.getElementById('fileName');
    const fileSize = document.getElementById('fileSize');
    const analyzeBtn = document.getElementById('analyzeBtn');
    const pipelinePreview = document.getElementById('pipelinePreview');
    const uploadForm = document.getElementById('uploadForm');

    if (!dropZone) return;

    // Click to upload
    dropZone.addEventListener('click', () => fileInput.click());

    // Drag events
    ['dragenter', 'dragover'].forEach(evt => {
        dropZone.addEventListener(evt, (e) => {
            e.preventDefault();
            dropZone.classList.add('dragover');
        });
    });
    ['dragleave', 'drop'].forEach(evt => {
        dropZone.addEventListener(evt, (e) => {
            e.preventDefault();
            dropZone.classList.remove('dragover');
        });
    });

    // Drop files
    dropZone.addEventListener('drop', (e) => {
        const files = e.dataTransfer.files;
        if (files.length > 0) {
            handleFiles(files);
        }
    });

    // File input change
    fileInput.addEventListener('change', () => {
        if (fileInput.files.length > 0) {
            handleFiles(fileInput.files);
        }
    });

    function handleFiles(files) {
        const fileList = Array.from(files);
        const validFiles = fileList.filter(f => f.name.toLowerCase().endsWith('.csv'));
        
        if (validFiles.length === 0) {
            alert('Please upload CSV files only.');
            return;
        }

        if (validFiles.length < fileList.length) {
            alert(`Skipped ${fileList.length - validFiles.length} non-CSV files.`);
        }

        // Update file input with only valid files
        const dt = new DataTransfer();
        validFiles.forEach(f => dt.items.add(f));
        fileInput.files = dt.files;

        // Show file info
        if (validFiles.length === 1) {
            fileName.textContent = validFiles[0].name;
            fileSize.textContent = formatSize(validFiles[0].size);
        } else {
            const totalSize = validFiles.reduce((acc, f) => acc + f.size, 0);
            fileName.textContent = `${validFiles.length} files selected`;
            fileSize.textContent = `Total size: ${formatSize(totalSize)}`;
        }
        
        fileSelected.style.display = 'flex';

        // Show pipeline preview
        pipelinePreview.style.display = 'block';

        // Enable analyze button
        analyzeBtn.disabled = false;
    }

    function formatSize(bytes) {
        if (bytes < 1024) return bytes + ' B';
        if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
        return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
    }

    // Form submit — AJAX upload & progress tracking
    if (uploadForm) {
        uploadForm.addEventListener('submit', (e) => {
            e.preventDefault();

            // Elements
            const overlay = document.getElementById('uploadOverlay');
            const statusText = document.getElementById('uploadStatusText');
            const progressDetail = document.getElementById('uploadProgressDetail');
            const progressBar = document.getElementById('uploadProgressBar');

            const indUpload = document.getElementById('indUpload');
            const indStage1 = document.getElementById('indStage1');
            const indIPS = document.getElementById('indIPS');
            const indSaving = document.getElementById('indSaving');

            const upStepStage1 = document.getElementById('upStepStage1');
            const upStepIPS = document.getElementById('upStepIPS');
            const upStepSaving = document.getElementById('upStepSaving');

            if (!overlay) return;

            // Show overlay
            overlay.style.display = 'flex';
            overlay.style.opacity = '1';

            // Disable buttons
            analyzeBtn.disabled = true;

            // XHR configuration
            const xhr = new XMLHttpRequest();
            const formData = new FormData(uploadForm);

            // Progress listener
            xhr.upload.addEventListener('progress', (event) => {
                if (event.lengthComputable) {
                    const percent = Math.round((event.loaded / event.total) * 100);
                    progressBar.style.width = percent + '%';
                    progressDetail.textContent = `Uploading files: ${percent}% (${formatSize(event.loaded)} of ${formatSize(event.total)})`;
                    
                    if (percent >= 100) {
                        statusText.textContent = "Processing & Running ML Pipeline...";
                        progressDetail.textContent = "Analyzing flows with Stage 1 Binary Classifier...";
                        
                        // Mark step 1 done, highlight step 2
                        indUpload.style.borderColor = 'var(--text-muted)';
                        indUpload.style.color = 'var(--text-muted)';
                        indUpload.innerHTML = '✓';
                        
                        upStepStage1.style.opacity = '1';
                        indStage1.style.borderColor = 'var(--green-bright)';
                        indStage1.style.color = 'var(--green-bright)';
                    }
                }
            });

            // Timed transitions for steps once upload is complete
            let stepIntervals = [];
            const simulateAnalysisSteps = () => {
                // Step 3: IPS & Stateful inspection starts
                stepIntervals.push(setTimeout(() => {
                    statusText.textContent = "Running IPS Rules & Signatures...";
                    progressDetail.textContent = "Evaluating anomalies against signature patterns...";
                    
                    indStage1.style.borderColor = 'var(--text-muted)';
                    indStage1.style.color = 'var(--text-muted)';
                    indStage1.innerHTML = '✓';

                    upStepIPS.style.opacity = '1';
                    indIPS.style.borderColor = 'var(--green-bright)';
                    indIPS.style.color = 'var(--green-bright)';
                }, 4000));

                // Step 4: Finalizing & saving logs
                stepIntervals.push(setTimeout(() => {
                    statusText.textContent = "Generating Forensic Report...";
                    progressDetail.textContent = "Committing threat database logs...";

                    indIPS.style.borderColor = 'var(--text-muted)';
                    indIPS.style.color = 'var(--text-muted)';
                    indIPS.innerHTML = '✓';

                    upStepSaving.style.opacity = '1';
                    indSaving.style.borderColor = 'var(--green-bright)';
                    indSaving.style.color = 'var(--green-bright)';
                }, 8000));
            };

            // Start timeline simulation
            xhr.upload.addEventListener('load', () => {
                simulateAnalysisSteps();
            });

            // Completion listener
            xhr.onreadystatechange = () => {
                if (xhr.readyState === XMLHttpRequest.DONE) {
                    // Clear scheduled UI state simulation
                    stepIntervals.forEach(t => clearTimeout(t));

                    if (xhr.status === 200) {
                        try {
                            const res = JSON.parse(xhr.responseText);
                            if (res.success && res.redirect_url) {
                                // Final checkmarks
                                indSaving.style.borderColor = 'var(--text-muted)';
                                indSaving.style.color = 'var(--text-muted)';
                                indSaving.innerHTML = '✓';
                                
                                statusText.textContent = "Redirecting to Results...";
                                progressDetail.textContent = "Threat dashboard loading...";
                                
                                setTimeout(() => {
                                    window.location.href = res.redirect_url;
                                }, 500);
                            } else {
                                alert("Analysis error: " + (res.error || "Unknown error"));
                                overlay.style.display = 'none';
                                analyzeBtn.disabled = false;
                            }
                        } catch (e) {
                            alert("Failed to parse response: " + e.message);
                            overlay.style.display = 'none';
                            analyzeBtn.disabled = false;
                        }
                    } else {
                        alert("An error occurred during submission. Status: " + xhr.status);
                        overlay.style.display = 'none';
                        analyzeBtn.disabled = false;
                    }
                }
            };

            // Open & Send
            xhr.open('POST', uploadForm.action, true);
            xhr.setRequestHeader('X-Requested-With', 'XMLHttpRequest');
            xhr.send(formData);
        });
    }
});
