function toggleAdType() {
    const customAd = document.getElementById('custom_ad').checked;
    const imageAd = document.getElementById('image_ad').checked;

    const customSection = document.getElementById('customDesignSection');
    const imageSection = document.getElementById('imageUploadSection');

    if (customAd) {
        customSection.style.display = 'contents';
        imageSection.style.display = 'none';
        // Remove required attribute from image input
        document.getElementById('adImageFile').removeAttribute('required');
    } else if (imageAd) {
        customSection.style.display = 'none';
        imageSection.style.display = 'block';
        // Add required attribute to image input
        document.getElementById('adImageFile').setAttribute('required', 'required');
    }

    updatePreview();
}

function previewImage() {
    const file = document.getElementById('adImageFile').files[0];
    const preview = document.getElementById('imagePreview');
    const previewImg = document.getElementById('previewImg');

    if (file) {
        const reader = new FileReader();
        reader.onload = function (e) {
            previewImg.src = e.target.result;
            preview.style.display = 'block';
        };
        reader.readAsDataURL(file);
    } else {
        preview.style.display = 'none';
    }
}

function renderAdPreviewDom(previewContent, { iconEl, title, description, ctaText, noteText }) {
    const header = document.createElement('div');
    header.className = 'd-flex align-items-center mb-2';
    header.appendChild(iconEl);

    const heading = document.createElement('h6');
    heading.className = 'preview-title mb-0';
    heading.textContent = title;
    header.appendChild(heading);

    const descEl = document.createElement('p');
    descEl.className = 'preview-description mb-3';
    descEl.textContent = description;

    const ctaBtn = document.createElement('button');
    ctaBtn.className = 'btn btn-sm preview-cta';
    ctaBtn.textContent = ctaText;

    const nodes = [header, descEl, ctaBtn];
    if (noteText) {
        const noteWrap = document.createElement('div');
        noteWrap.className = 'mt-2';
        const small = document.createElement('small');
        small.style.opacity = '0.7';
        const infoIcon = document.createElement('i');
        infoIcon.className = 'bi bi-info-circle me-1';
        small.appendChild(infoIcon);
        small.appendChild(document.createTextNode(noteText));
        noteWrap.appendChild(small);
        nodes.push(noteWrap);
    }

    previewContent.replaceChildren(...nodes);
}

function updatePreview() {
    const customAd = document.getElementById('custom_ad').checked;
    const title = document.getElementById('adTitle').value || 'Amazing Product Launch!';
    const description = document.getElementById('adDescription').value || 'Discover amazing features that will boost your productivity...';
    const ctaText = document.getElementById('ctaText').value || 'Try Now!';
    const preview = document.getElementById('adPreview');
    const previewContent = preview.querySelector('.ad-preview-content');

    if (!customAd) {
        preview.style.background = 'linear-gradient(135deg, #6c757d 0%, #495057 100%)';
        preview.style.color = 'white';

        const iconEl = document.createElement('i');
        iconEl.className = 'bi bi-image preview-icon me-2';
        renderAdPreviewDom(previewContent, {
            iconEl,
            title,
            description,
            ctaText,
            noteText: 'Image will be displayed when uploaded',
        });
        return;
    }

    const bgColor = document.getElementById('bgColor').value;
    const textColor = document.getElementById('textColor').value;
    const icon = document.getElementById('adIcon').value;

    preview.style.background = `linear-gradient(135deg, ${bgColor} 0%, ${adjustColor(bgColor, -20)} 100%)`;
    preview.style.color = textColor;

    const iconEl = document.createElement('span');
    iconEl.className = 'preview-icon me-2';
    iconEl.textContent = icon;
    renderAdPreviewDom(previewContent, {
        iconEl,
        title,
        description,
        ctaText,
        noteText: null,
    });

    // Update color text inputs
    document.getElementById('bgColorText').value = bgColor;
    document.getElementById('textColorText').value = textColor;
}

function syncColor(type) {
    if (type === 'bg') {
        const textValue = document.getElementById('bgColorText').value;
        document.getElementById('bgColor').value = textValue;
    } else {
        const textValue = document.getElementById('textColorText').value;
        document.getElementById('textColor').value = textValue;
    }
    updatePreview();
}

function adjustColor(color, amount) {
    const usePound = color[0] === '#';
    const col = usePound ? color.slice(1) : color;
    const num = parseInt(col, 16);
    let r = (num >> 16) + amount;
    let g = (num >> 8 & 0x00FF) + amount;
    let b = (num & 0x0000FF) + amount;
    r = r > 255 ? 255 : r < 0 ? 0 : r;
    g = g > 255 ? 255 : g < 0 ? 0 : g;
    b = b > 255 ? 255 : b < 0 ? 0 : b;
    return (usePound ? '#' : '') + (r << 16 | g << 8 | b).toString(16).padStart(6, '0');
}

function resetPreview() {
    setTimeout(() => {
        document.getElementById('custom_ad').checked = true;
        document.getElementById('bgColor').value = '#667eea';
        document.getElementById('textColor').value = '#ffffff';
        document.getElementById('adIcon').value = '🚀';
        toggleAdType();
        updatePreview();
    }, 100);
}

// Initialize preview
document.addEventListener('DOMContentLoaded', function () {
    toggleAdType();
    updatePreview();
});
