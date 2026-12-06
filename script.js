
'use strict';

/* ========================================
   EVOLVE. — Interactive Features
======================================== */

// 01. 경험 및 근거 펼치기 / 접기
const detailButtons = document.querySelectorAll('.detail-toggle');

detailButtons.forEach((button) => {

    const detailId = button.getAttribute('aria-controls');
    const detail = document.getElementById(detailId);
    const label = button.querySelector('.toggle-label');
    const icon = button.querySelector('.toggle-icon');

    if (!detail || !label || !icon) {
        return;
    }

    button.addEventListener('click', () => {

        const isExpanded =
            button.getAttribute('aria-expanded') === 'true';

        // 접근성 상태 변경
        button.setAttribute(
            'aria-expanded',
            String(!isExpanded)
        );

        // 상세 콘텐츠 표시 및 숨김
        detail.hidden = isExpanded;

        // 버튼 문구 변경
        label.textContent = isExpanded
            ? '경험 및 근거 자세히 보기'
            : '경험 및 근거 접기';

        // 버튼 아이콘 변경
        icon.textContent = isExpanded ? '+' : '−';

    });

});
