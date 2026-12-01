
/* =========================================================
   MetaScan - Digital Image Forensics & Privacy Analyzer
   Complete Frontend JavaScript
========================================================= */

document.addEventListener("DOMContentLoaded", () => {

    /* =====================================================
       1. GLOBAL VARIABLES
    ===================================================== */

    let selectedFile = null;
    let currentAnalysis = null;
    let analyzedReports = [];
    let imagesAnalyzed = 0;
    let privacyRisksFound = 0;
    let forensicChecks = 0;

    const MAX_FILE_SIZE = 10 * 1024 * 1024;

    const ALLOWED_EXTENSIONS = [
        "jpg", "jpeg", "png", "webp",
        "tif", "tiff", "bmp", "gif"
    ];

    /* =====================================================
       2. COMMON HELPERS
    ===================================================== */

    const getElement = (id) => document.getElementById(id);

    function showMessage(element, message, type = "info") {
        if (!element) return;

        element.textContent = message;
        element.classList.remove("hidden");

        element.dataset.type = type;
    }

    function hideElement(element) {
        if (element) {
            element.classList.add("hidden");
        }
    }

    function formatSize(bytes) {
        if (bytes === undefined || bytes === null) return "—";

        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) {
            return `${(bytes / 1024).toFixed(2)} KB`;
        }

        return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    }

    function safeValue(value, fallback = "Not Available") {
        if (value === null || value === undefined || value === "") {
            return fallback;
        }

        if (typeof value === "object") {
            return JSON.stringify(value);
        }

        return String(value);
    }

    function setText(id, value, fallback = "—") {
        const element = getElement(id);

        if (element) {
            element.textContent = safeValue(value, fallback);
        }
    }

    function setLoading(buttonId, spinnerId, loading, textId, normalText) {
        const button = getElement(buttonId);
        const spinner = getElement(spinnerId);
        const text = getElement(textId);

        if (button) button.disabled = loading;

        if (spinner) {
            spinner.classList.toggle("hidden", !loading);
        }

        if (text && normalText) {
            text.textContent = loading ? "Processing..." : normalText;
        }
    }

    async function apiRequest(url, options = {}) {
        const response = await fetch(url, options);

        let data;

        try {
            data = await response.json();
        } catch {
            data = {};
        }

        if (!response.ok) {
            throw new Error(
                data.message ||
                data.error ||
                `Server error (${response.status})`
            );
        }

        if (data.status === "error") {
            throw new Error(data.message || "Request failed.");
        }

        return data;
    }

    function validateImage(file) {
        if (!file) {
            return "Please select an image.";
        }

        const extension = file.name.split(".").pop().toLowerCase();

        if (!ALLOWED_EXTENSIONS.includes(extension)) {
            return "Unsupported image format.";
        }

        if (file.size > MAX_FILE_SIZE) {
            return "Image size must not exceed 10 MB.";
        }

        return null;
    }

    function createListItem(container, value) {
        if (!container) return;

        const li = document.createElement("li");
        li.textContent = safeValue(value);
        container.appendChild(li);
    }

    function clearContainer(container) {
        if (container) {
            container.replaceChildren();
        }
    }

    function getErrorMessage(error) {
        return error.message || "Something went wrong. Please try again.";
    }

    /* =====================================================
       3. GLOBAL STATUS BANNER
    ===================================================== */

    const statusBanner = getElement("status-banner");
    const statusBannerText = getElement("status-banner-text");

    function showBanner(message) {
        if (!statusBanner || !statusBannerText) return;

        statusBannerText.textContent = message;
        statusBanner.classList.remove("hidden");
    }

    getElement("status-banner-close")?.addEventListener("click", () => {
        hideElement(statusBanner);
    });

    /* =====================================================
       4. NAVIGATION
    ===================================================== */

    const navButtons = document.querySelectorAll("[data-nav]");

    
function showView(viewName) {
    const workspace = getElement("view-workspace");
    const reports = getElement("view-reports");
    const about = getElement("view-about");

    // Hide all views
    [workspace, reports, about].forEach(view => {
        if (view) {
            view.classList.add("hidden");
            view.classList.remove("active");
        }
    });

    // Update navigation buttons
    navButtons.forEach(button => {
        button.classList.toggle(
            "active",
            button.dataset.nav === viewName
        );
    });

    // Show selected view
    if (viewName === "reports") {
        reports?.classList.remove("hidden");
        reports?.classList.add("active");

        renderReports();

    } else if (viewName === "about") {
        about?.classList.remove("hidden");
        about?.classList.add("active");

    } else {
        workspace?.classList.remove("hidden");
        workspace?.classList.add("active");

        if (viewName === "analyze") {
            getElement("analyze-section")?.scrollIntoView({
                behavior: "smooth",
                block: "start"
            });
        } else {
            window.scrollTo({
                top: 0,
                behavior: "smooth"
            });
        }
    }
}


    navButtons.forEach(button => {
        button.addEventListener("click", () => {
            showView(button.dataset.nav);
        });
    });

    getElement("brand-home")?.addEventListener("click", event => {
        event.preventDefault();
        showView("dashboard");
    });

    getElement("hero-upload-cta")?.addEventListener("click", () => {
        showView("analyze");

        getElement("image-input")?.click();
    });

    getElement("reports-goto-analyze")?.addEventListener("click", () => {
        showView("analyze");
        getElement("image-input")?.click();
    });

    /* =====================================================
       5. MAIN IMAGE UPLOAD AND PREVIEW
    ===================================================== */

    const imageInput = getElement("image-input");
    const dropZone = getElement("drop-zone");
    const previewPanel = getElement("preview-panel");
    const imagePreview = getElement("image-preview");

    const previewFilename = getElement("preview-filename");
    const previewFilesize = getElement("preview-filesize");
    const previewDimensions = getElement("preview-dimensions");
    const previewStatus = getElement("preview-status");

    const analyzeButton = getElement("analyze-btn");
    const removeImageButton = getElement("remove-image-btn");

    function displayImagePreview(file) {
        const error = validateImage(file);

        if (error) {
            showBanner(error);
            return;
        }

        selectedFile = file;

        if (imagePreview.src.startsWith("blob:")) {
            URL.revokeObjectURL(imagePreview.src);
        }

        const imageURL = URL.createObjectURL(file);

        imagePreview.src = imageURL;

        previewPanel?.classList.remove("hidden");

        setText("preview-filename", file.name);
        setText("preview-filesize", formatSize(file.size));
        setText("preview-dimensions", "Reading...");

        if (previewStatus) {
            previewStatus.textContent = "Ready for forensic scan";
        }

        hideElement(getElement("results-section"));

        const image = new Image();

        image.onload = () => {
            setText(
                "preview-dimensions",
                `${image.naturalWidth} × ${image.naturalHeight}`
            );
        };

        image.onerror = () => {
            setText("preview-dimensions", "Unable to read dimensions");
        };

        image.src = imageURL;
    }

    imageInput?.addEventListener("change", () => {
        const file = imageInput.files?.[0];

        if (file) {
            displayImagePreview(file);
        }
    });

    dropZone?.addEventListener("click", event => {
        if (event.target.closest("button")) return;

        imageInput?.click();
    });

    getElement("browse-btn")?.addEventListener("click", event => {
        event.stopPropagation();
        imageInput?.click();
    });

    dropZone?.addEventListener("keydown", event => {
        if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            imageInput?.click();
        }
    });

    ["dragenter", "dragover"].forEach(eventName => {
        dropZone?.addEventListener(eventName, event => {
            event.preventDefault();
            dropZone.classList.add("drag-active");
        });
    });

    ["dragleave", "drop"].forEach(eventName => {
        dropZone?.addEventListener(eventName, event => {
            event.preventDefault();
            dropZone.classList.remove("drag-active");
        });
    });

    dropZone?.addEventListener("drop", event => {
        const file = event.dataTransfer?.files?.[0];

        if (file) {
            displayImagePreview(file);
        }
    });

    removeImageButton?.addEventListener("click", () => {
        selectedFile = null;

        if (imagePreview?.src.startsWith("blob:")) {
            URL.revokeObjectURL(imagePreview.src);
        }

        if (imagePreview) imagePreview.src = "";

        if (imageInput) imageInput.value = "";

        hideElement(previewPanel);

        hideElement(getElement("results-section"));

        setText("preview-filename", "—");
        setText("preview-filesize", "—");
        setText("preview-dimensions", "Reading...");
    });

    /* =====================================================
       6. MAIN IMAGE ANALYSIS
    ===================================================== */

    analyzeButton?.addEventListener("click", extractMetadata);

    async function extractMetadata() {
        if (!selectedFile) {
            showBanner("Please select an image before analyzing.");
            return;
        }

        const error = validateImage(selectedFile);

        if (error) {
            showBanner(error);
            return;
        }

        const formData = new FormData();
        formData.append("image", selectedFile);

        setLoading(
            "analyze-btn",
            "analyze-spinner",
            true,
            "analyze-btn-text",
            "Analyze Image"
        );

        if (previewStatus) {
            previewStatus.textContent = "Analysis in progress...";
        }

        try {
            const data = await apiRequest("/analyze", {
                method: "POST",
                body: formData
            });

            currentAnalysis = data;

            displayAnalysis(data);

            imagesAnalyzed++;

            const risk = data.privacy_risk || {};

            if (
                Number(risk.score ?? risk.risk_score ?? 0) > 0 ||
                (risk.level && risk.level.toLowerCase() !== "low")
            ) {
                privacyRisksFound++;
            }

            const forensic = data.forensic_analysis;

            if (Array.isArray(forensic)) {
                forensicChecks += forensic.length;
            } else if (forensic && typeof forensic === "object") {
                forensicChecks += Object.keys(forensic).length;
            }

            updateDashboardStats();

            analyzedReports.push(data);

            renderReports();

            getElement("results-section")?.classList.remove("hidden");

            getElement("results-section")?.scrollIntoView({
                behavior: "smooth",
                block: "start"
            });

            if (previewStatus) {
                previewStatus.textContent = "Analysis completed";
            }

            showBanner("Image analysis completed successfully.");

            loadHashHistory();

        } catch (error) {
            showBanner(getErrorMessage(error));

            if (previewStatus) {
                previewStatus.textContent = "Analysis failed";
            }

        } finally {
            setLoading(
                "analyze-btn",
                "analyze-spinner",
                false,
                "analyze-btn-text",
                "Analyze Image"
            );
        }
    }

    /* =====================================================
       7. DISPLAY ANALYSIS RESULTS
    ===================================================== */

    function displayAnalysis(data) {
        const basic = data.basic_info || {};
        const risk = data.privacy_risk || {};
        const gps = data.gps || {};
        const exif = data.exif || {};

        setText("results-timestamp", `Analyzed at ${data.analyzed_at || "—"}`);

        setText("basic-filename", basic.filename);
        setText("basic-format", basic.format);
        setText(
            "basic-size",
            basic.file_size_formatted || formatSize(basic.file_size_bytes)
        );
        setText("basic-width", basic.width);
        setText("basic-height", basic.height);
        setText("basic-mode", basic.mode || basic.color_mode);

        setText("sha256-value", data.sha256);

        displayPrivacyRisk(risk);
        displayGPS(gps);
        displayEXIF(exif);
        displayForensicAnalysis(data.forensic_analysis);
    }

    /* =====================================================
       8. PRIVACY RISK DISPLAY
    ===================================================== */

    function displayPrivacyRisk(risk) {
        const score = Number(
            risk.score ?? risk.risk_score ?? 0
        );

        const level = safeValue(
            risk.level ?? risk.risk_level,
            "LOW"
        ).toUpperCase();

        const reasons = risk.reasons || risk.risk_factors || [];
        const recommendations =
            risk.recommendations || risk.privacy_recommendations || [];

        setText("risk-score-value", `${score} / 100`);

        const progress = getElement("risk-score-bar");

        if (progress) {
            progress.style.width = `${Math.max(0, Math.min(100, score))}%`;
        }

        const badge = getElement("risk-level-badge");

        if (badge) {
            badge.textContent = level;

            badge.classList.remove(
                "risk-low",
                "risk-medium",
                "risk-high",
                "risk-critical"
            );

            badge.classList.add(
                `risk-${level.toLowerCase()}`
            );
        }

        const reasonsList = getElement("risk-reasons-list");
        const recommendationsList =
            getElement("risk-recommendations-list");

        clearContainer(reasonsList);
        clearContainer(recommendationsList);

        if (Array.isArray(reasons)) {
            reasons.forEach(item => createListItem(reasonsList, item));
        } else {
            createListItem(reasonsList, reasons);
        }

        if (Array.isArray(recommendations)) {
            recommendations.forEach(item =>
                createListItem(recommendationsList, item)
            );
        } else {
            createListItem(recommendationsList, recommendations);
        }

        setText("risk-disclaimer", risk.disclaimer, "");
    }

    /* =====================================================
       9. GPS DISPLAY
    ===================================================== */

    function displayGPS(gps) {
        const latitude =
            gps.latitude ?? gps.lat ?? gps.latitude_decimal;

        const longitude =
            gps.longitude ?? gps.lon ?? gps.longitude_decimal;

        const altitude = gps.altitude;

        setText("gps-lat", latitude);
        setText("gps-lon", longitude);
        setText("gps-alt", altitude);

        const mapsLink = getElement("gps-maps-link");
        const unavailable = getElement("gps-unavailable");
        const warning = getElement("gps-warning-banner");

        if (
            latitude !== undefined &&
            longitude !== undefined &&
            latitude !== null &&
            longitude !== null
        ) {
            if (mapsLink) {
                mapsLink.href =
                    `https://www.google.com/maps?q=${encodeURIComponent(latitude)},${encodeURIComponent(longitude)}`;

                mapsLink.classList.remove("hidden");
            }

            hideElement(unavailable);

            if (warning) {
                warning.textContent =
                    "GPS coordinates were detected in this image.";
                warning.classList.remove("hidden");
            }

        } else {
            hideElement(mapsLink);

            unavailable?.classList.remove("hidden");

            hideElement(warning);

            setText("gps-lat", "GPS Data Not Available");
            setText("gps-lon", "GPS Data Not Available");
            setText("gps-alt", "Not Available");
        }
    }

    /* =====================================================
       10. EXIF METADATA DISPLAY
    ===================================================== */

    function displayEXIF(exif) {
        const summaryGrid = getElement("exif-summary-grid");
        const tagsBody = getElement("other-tags-tbody");

        clearContainer(summaryGrid);
        clearContainer(tagsBody);

        const summary = exif.summary || {};
        const tags = exif.other_tags || [];

        const summaryEntries = Object.entries(summary);

        if (summaryEntries.length === 0) {
            const empty = document.createElement("p");
            empty.textContent = "No summary metadata available.";
            summaryGrid?.appendChild(empty);
        }

        summaryEntries.forEach(([key, value]) => {
            const item = document.createElement("div");
            item.className = "exif-summary-item";

            const label = document.createElement("span");
            label.className = "meta-label";
            label.textContent = key.replaceAll("_", " ");

            const content = document.createElement("span");
            content.className = "meta-val";
            content.textContent = safeValue(value);

            item.append(label, content);
            summaryGrid?.appendChild(item);
        });

        const tagEntries = Array.isArray(tags)
    ? tags.map(item => [item.tag, item.value])
    : Object.entries(tags);

        setText("exif-count-badge", `${tagEntries.length} EXIF Tags`);
        setText("other-tags-count", tagEntries.length);

        if (tagEntries.length === 0) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 2;
            cell.className = "empty-cell";
            cell.textContent = "No additional EXIF tags available.";

            row.appendChild(cell);
            tagsBody?.appendChild(row);

        } else {
            tagEntries.forEach(([key, value]) => {
                const row = document.createElement("tr");

                const nameCell = document.createElement("td");
                nameCell.textContent = key;

                const valueCell = document.createElement("td");
                valueCell.textContent = safeValue(value);

                row.append(nameCell, valueCell);
                tagsBody?.appendChild(row);
            });
        }
    }

    /* =====================================================
       11. EXIF TAG SEARCH
    ===================================================== */

    getElement("other-tags-search")?.addEventListener("input", event => {
        const search = event.target.value.toLowerCase();

        const rows = getElement("other-tags-tbody")
            ?.querySelectorAll("tr");

        rows?.forEach(row => {
            row.style.display =
                row.textContent.toLowerCase().includes(search)
                    ? ""
                    : "none";
        });
    });

    /* =====================================================
       12. FORENSIC ANALYSIS DISPLAY
    ===================================================== */

    function displayForensicAnalysis(forensic) {
        const container = getElement("forensic-indicators-list");

        clearContainer(container);

        if (!forensic || Object.keys(forensic).length === 0) {
            const message = document.createElement("p");
            message.textContent = "No forensic indicators available.";
            container?.appendChild(message);
            return;
        }

        const entries = Array.isArray(forensic)
            ? forensic.map((item, index) => [index + 1, item])
            : Object.entries(forensic);

        entries.forEach(([key, value]) => {
            const card = document.createElement("div");
            card.className = "forensic-item";

            const heading = document.createElement("h4");
            heading.textContent = String(key).replaceAll("_", " ");

            const description = document.createElement("p");
            description.textContent =
                typeof value === "object"
                    ? safeValue(value)
                    : String(value);

            card.append(heading, description);
            container?.appendChild(card);
        });
    }

    /* =====================================================
       13. SHA-256 HASH GENERATOR
    ===================================================== */

    const hashInput = getElement("hash-image-input");
    const generateHashButton = getElement("generate-hash-btn");

    generateHashButton?.addEventListener("click", generateHash);

    async function generateHash() {
        const file = hashInput?.files?.[0];

        const message = getElement("hash-generator-message");
        const result = getElement("generated-hash-result");

        const error = validateImage(file);

        if (error) {
            showMessage(message, error, "error");
            return;
        }

        const formData = new FormData();
        formData.append("image", file);

        generateHashButton.disabled = true;
        generateHashButton.textContent = "Generating...";

        try {
            const data = await apiRequest("/generate-hash", {
                method: "POST",
                body: formData
            });

            const record = data.record || {};

            setText("generated-hash-value", record.sha256 || data.sha256);

            result?.classList.remove("hidden");

            showMessage(
                message,
                data.message || "SHA-256 hash generated successfully.",
                "success"
            );

            await loadHashHistory();

            updateDashboardStats();

        } catch (error) {
            showMessage(message, getErrorMessage(error), "error");

        } finally {
            generateHashButton.disabled = false;
            generateHashButton.textContent = "Generate SHA-256 Hash";
        }
    }

    /* =====================================================
       14. COPY GENERATED HASH
    ===================================================== */

    getElement("copy-generated-hash-btn")?.addEventListener("click", async () => {
        const hash = getElement("generated-hash-value")?.textContent;

        if (!hash || hash === "—") {
            showBanner("No generated hash available.");
            return;
        }

        try {
            await navigator.clipboard.writeText(hash);
            showMessage(
                getElement("hash-generator-message"),
                "Hash copied successfully.",
                "success"
            );
        } catch {
            showBanner("Unable to copy hash. Please copy it manually.");
        }
    });

    /* =====================================================
       15. HASH HISTORY
    ===================================================== */

    async function loadHashHistory() {
        const tbody = getElement("hash-history-tbody");

        if (!tbody) return;

        try {
            const data = await apiRequest("/hash-history");

            displayHashHistory(data.history || []);

        } catch (error) {
            clearContainer(tbody);

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 5;
            cell.className = "empty-cell";
            cell.textContent = getErrorMessage(error);

            row.appendChild(cell);
            tbody.appendChild(row);
        }
    }

    function displayHashHistory(history) {
        const tbody = getElement("hash-history-tbody");

        if (!tbody) return;

        clearContainer(tbody);

        if (history.length === 0) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 5;
            cell.className = "empty-cell";
            cell.textContent = "No hash history available.";

            row.appendChild(cell);
            tbody.appendChild(row);
            return;
        }

        history.forEach(record => {
            const row = document.createElement("tr");

            const filename = document.createElement("td");
            filename.textContent = record.filename;

            const size = document.createElement("td");
            size.textContent =
                record.file_size_formatted ||
                formatSize(record.file_size_bytes);

            const hash = document.createElement("td");
            hash.textContent = record.sha256;
            hash.className = "mono";

            const date = document.createElement("td");
            date.textContent = record.generated_at;

            const action = document.createElement("td");

            const deleteButton = document.createElement("button");
            deleteButton.type = "button";
            deleteButton.className = "btn btn-danger-outline btn-sm";
            deleteButton.textContent = "Delete";

            deleteButton.addEventListener("click", () => {
                deleteHashRecord(record.id);
            });

            action.appendChild(deleteButton);

            row.append(filename, size, hash, date, action);
            tbody.appendChild(row);
        });
    }

    /* =====================================================
       16. DELETE ONE HISTORY RECORD
    ===================================================== */

    async function deleteHashRecord(recordId) {
        if (!confirm("Delete this hash record?")) return;

        try {
            const data = await apiRequest(
                `/hash-history/${recordId}`,
                { method: "DELETE" }
            );

            showBanner(data.message || "History record deleted.");

            await loadHashHistory();

        } catch (error) {
            showBanner(getErrorMessage(error));
        }
    }

    /* =====================================================
       17. CLEAR ALL HASH HISTORY
    ===================================================== */

    getElement("clear-hash-history-btn")?.addEventListener("click", async () => {
        if (!confirm("Are you sure you want to delete all hash history?")) {
            return;
        }

        try {
            const data = await apiRequest("/hash-history", {
                method: "DELETE"
            });

            showBanner(data.message || "Hash history cleared.");

            await loadHashHistory();

            hideElement(getElement("generated-hash-result"));

            setText("generated-hash-value", "—");

            updateDashboardStats();

        } catch (error) {
            showBanner(getErrorMessage(error));
        }
    });

    /* =====================================================
       18. COMPARE TWO UPLOADED IMAGES
    ===================================================== */

    const compareButton = getElement("compare-hashes-btn");

    compareButton?.addEventListener("click", compareTwoImages);

    getElement("compare-image-1-input")?.addEventListener("change", event => {
        const file = event.target.files?.[0];

        setText(
            "compare-image-1-filename",
            file ? file.name : "No image selected"
        );

        setText("compare-image-1-hash", "—");
        hideElement(getElement("compare-hashes-result"));
    });

    getElement("compare-image-2-input")?.addEventListener("change", event => {
        const file = event.target.files?.[0];

        setText(
            "compare-image-2-filename",
            file ? file.name : "No image selected"
        );

        setText("compare-image-2-hash", "—");
        hideElement(getElement("compare-hashes-result"));
    });

    async function compareTwoImages() {
        const image1 = getElement("compare-image-1-input")?.files?.[0];
        const image2 = getElement("compare-image-2-input")?.files?.[0];

        const message = getElement("compare-hashes-message");
        const resultBox = getElement("compare-hashes-result");

        const error1 = validateImage(image1);
        const error2 = validateImage(image2);

        if (error1 || error2) {
            showMessage(message, error1 || error2, "error");
            return;
        }

        const formData = new FormData();

        formData.append("image1", image1);
        formData.append("image2", image2);

        setLoading(
            "compare-hashes-btn",
            "compare-hashes-spinner",
            true,
            "compare-hashes-btn-text",
            "Compare Hashes"
        );

        try {
            const data = await apiRequest("/compare-hashes", {
                method: "POST",
                body: formData
            });

            setText("compare-image-1-hash", data.image1?.sha256);
            setText("compare-image-2-hash", data.image2?.sha256);

            setText("compare-result-file1", data.image1?.filename);
            setText("compare-result-file2", data.image2?.filename);

            setText("compare-result-hash1", data.image1?.sha256);
            setText("compare-result-hash2", data.image2?.sha256);

            const badge = getElement("compare-hashes-badge");

            if (badge) {
                badge.textContent = data.result || (
                    data.is_match ? "MATCH" : "NO MATCH"
                );

                badge.classList.toggle("match", Boolean(data.is_match));
                badge.classList.toggle("mismatch", !data.is_match);
            }

            setText(
                "compare-hashes-status-text",
                data.message || (
                    data.is_match
                        ? "Both images are byte-for-byte identical."
                        : "The images have different SHA-256 hashes."
                )
            );

            resultBox?.classList.remove("hidden");

            showMessage(
                message,
                "Image comparison completed successfully.",
                "success"
            );

        } catch (error) {
            showMessage(message, getErrorMessage(error), "error");
        } finally {
            setLoading(
                "compare-hashes-btn",
                "compare-hashes-spinner",
                false,
                "compare-hashes-btn-text",
                "Compare Hashes"
            );
        }
    }

    /* =====================================================
       19. COMPARE MAIN ANALYSIS HASH WITH ANOTHER HASH
    ===================================================== */

    const compareHashButton = getElement("compare-hash-btn");

    compareHashButton?.addEventListener("click", compareSingleHash);

    const compareFileInput = getElement("compare-file-input");

    compareFileInput?.addEventListener("change", () => {
        const file = compareFileInput.files?.[0];

        setText(
            "compare-file-name",
            file ? file.name : "No second image selected"
        );

        if (file) {
            getElement("clear-compare-file-btn")?.classList.remove("hidden");
        } else {
            hideElement(getElement("clear-compare-file-btn"));
        }
    });

    getElement("clear-compare-file-btn")?.addEventListener("click", () => {
        if (compareFileInput) compareFileInput.value = "";

        setText("compare-file-name", "No second image selected");

        hideElement(getElement("clear-compare-file-btn"));
    });

    async function compareSingleHash() {
        if (!currentAnalysis?.sha256) {
            showBanner("Analyze an image first.");
            return;
        }

        const primaryHash = currentAnalysis.sha256;

        const secondaryHashInput =
            getElement("compare-hash-input")?.value.trim();

        const secondFile = compareFileInput?.files?.[0];

        if (!secondaryHashInput && !secondFile) {
            showBanner("Enter a SHA-256 hash or upload another image.");
            return;
        }

        if (secondaryHashInput && secondFile) {
            showBanner("Please use either a hash or an uploaded image, not both.");
            return;
        }

        if (
            secondaryHashInput &&
            !/^[a-fA-F0-9]{64}$/.test(secondaryHashInput)
        ) {
            showBanner("Please enter a valid 64-character SHA-256 hash.");
            return;
        }

        if (secondFile) {
            const error = validateImage(secondFile);

            if (error) {
                showBanner(error);
                return;
            }
        }

        setLoading(
            "compare-hash-btn",
            "compare-spinner",
            true,
            null,
            null
        );

        const button = getElement("compare-hash-btn");
        if (button) button.disabled = true;

        try {
            let options;

            if (secondFile) {
                const formData = new FormData();

                formData.append("primary_hash", primaryHash);
                formData.append("second_image", secondFile);

                options = {
                    method: "POST",
                    body: formData
                };

            } else {
                options = {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        primary_hash: primaryHash,
                        secondary_hash: secondaryHashInput
                    })
                };
            }

            const data = await apiRequest("/compare-hash", options);

            const resultBox = getElement("hash-compare-result");

            const badge = getElement("compare-result-badge");

            if (badge) {
                badge.textContent = data.result;

                badge.classList.toggle("match", Boolean(data.is_match));
                badge.classList.toggle("mismatch", !data.is_match);
            }

            setText(
                "compare-result-source",
                data.secondary_source
            );

            setText(
                "compare-result-explanation",
                data.explanation || data.message
            );

            setText("compare-primary-echo", data.primary_hash);
            setText("compare-secondary-echo", data.secondary_hash);

            setText(
                "compare-result-disclaimer",
                data.disclaimer,
                ""
            );

            resultBox?.classList.remove("hidden");

        } catch (error) {
            showBanner(getErrorMessage(error));

        } finally {
            if (button) button.disabled = false;

            hideElement(getElement("compare-spinner"));
        }
    }

    /* =====================================================
       20. COPY MAIN ANALYSIS HASH
    ===================================================== */

    getElement("copy-hash-btn")?.addEventListener("click", async () => {
        const hash = currentAnalysis?.sha256;

        if (!hash) {
            showBanner("No analysis hash available.");
            return;
        }

        try {
            await navigator.clipboard.writeText(hash);
            showBanner("SHA-256 hash copied successfully.");
        } catch {
            showBanner("Unable to copy hash.");
        }
    });

    /* =====================================================
       21. GENERATE AND DOWNLOAD PDF REPORT
    ===================================================== */

    getElement("download-report-btn")?.addEventListener(
        "click",
        downloadReport
    );

    async function downloadReport() {
        if (!currentAnalysis) {
            showBanner("Analyze an image before generating a report.");
            return;
        }

        const button = getElement("download-report-btn");

        setLoading(
            "download-report-btn",
            "report-spinner",
            true,
            "download-report-text",
            "Download Report (PDF)"
        );

        try {
            const response = await fetch("/generate-report", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify(currentAnalysis)
            });

            if (!response.ok) {
                let errorMessage = "Unable to generate PDF report.";

                try {
                    const errorData = await response.json();
                    errorMessage =
                        errorData.message ||
                        errorData.error ||
                        errorMessage;
                } catch {
                    // Keep default error message.
                }

                throw new Error(errorMessage);
            }

            const blob = await response.blob();

            const downloadURL = URL.createObjectURL(blob);

            const link = document.createElement("a");
            link.href = downloadURL;

            const filename =
                currentAnalysis.basic_info?.filename || "image";

            link.download =
                `MetaScan_Report_${filename.replace(/\.[^/.]+$/, "")}.pdf`;

            document.body.appendChild(link);
            link.click();
            link.remove();

            URL.revokeObjectURL(downloadURL);

            showBanner("PDF report downloaded successfully.");

        } catch (error) {
            showBanner(getErrorMessage(error));

        } finally {
            setLoading(
                "download-report-btn",
                "report-spinner",
                false,
                "download-report-text",
                "Download Report (PDF)"
            );

            if (button) button.disabled = false;
        }
    }

    /* =====================================================
       22. REPORTS PAGE
    ===================================================== */

    function renderReports() {
        const tbody = getElement("reports-tbody");

        if (!tbody) return;

        clearContainer(tbody);

        if (analyzedReports.length === 0) {
            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 6;
            cell.className = "empty-cell";
            cell.textContent =
                "No images have been analyzed in this session yet.";

            row.appendChild(cell);
            tbody.appendChild(row);

            return;
        }

        analyzedReports.forEach((report, index) => {
            const basic = report.basic_info || {};
            const risk = report.privacy_risk || {};

            const row = document.createElement("tr");

            const date = document.createElement("td");
            date.textContent = report.analyzed_at || "—";

            const filename = document.createElement("td");
            filename.textContent = basic.filename || "—";

            const format = document.createElement("td");
            format.textContent =
                `${basic.format || "—"} / ${basic.width || "—"} × ${basic.height || "—"}`;

            const hash = document.createElement("td");
            hash.textContent = report.sha256 || "—";
            hash.className = "mono";

            const privacy = document.createElement("td");
            privacy.textContent =
                risk.level ||
                risk.risk_level ||
                "—";

            const action = document.createElement("td");

            const downloadButton = document.createElement("button");

            downloadButton.type = "button";
            downloadButton.className = "btn btn-primary btn-sm";
            downloadButton.textContent = "Download PDF";

            downloadButton.addEventListener("click", () => {
                downloadReportForRecord(report, index);
            });

            action.appendChild(downloadButton);

            row.append(date, filename, format, hash, privacy, action);

            tbody.appendChild(row);
        });
    }

    async function downloadReportForRecord(report, index) {
        try {
            const response = await fetch("/generate-report", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify(report)
            });

            if (!response.ok) {
                throw new Error("Unable to generate PDF report.");
            }

            const blob = await response.blob();
            const url = URL.createObjectURL(blob);

            const link = document.createElement("a");

            const filename =
                report.basic_info?.filename || `image_${index + 1}`;

            link.href = url;
            link.download =
                `MetaScan_Report_${filename.replace(/\.[^/.]+$/, "")}.pdf`;

            document.body.appendChild(link);
            link.click();
            link.remove();

            URL.revokeObjectURL(url);

            showBanner("Report downloaded successfully.");

        } catch (error) {
            showBanner(getErrorMessage(error));
        }
    }

    /* =====================================================
       23. DASHBOARD STATISTICS
    ===================================================== */

    async function updateDashboardStats() {
        setText("stat-images-analyzed", imagesAnalyzed);
        setText("stat-privacy-risks", privacyRisksFound);

        setText("stat-forensic-checks", forensicChecks);

        try {
            const data = await apiRequest("/hash-history");

            const history = data.history || [];

            setText("stat-files-hashed", history.length);

        } catch {
            // Keep the dashboard available if history cannot load.
        }
    }

    /* =====================================================
       24. INITIAL APPLICATION LOAD
    ===================================================== */

    loadHashHistory();

    updateDashboardStats();

});
